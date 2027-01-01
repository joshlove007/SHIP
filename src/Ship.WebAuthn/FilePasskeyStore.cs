using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Ship.WebAuthn;

/// <summary>
/// One file per person, <c>&lt;id&gt;.bin</c>. The host says how a file is read and written, so it can encrypt it and keep it
/// private: whoever can write one can add their own passkey to that account.
/// </summary>
/// <remarks>
/// A credential ID is a key across every file. The folder keeps an index of them (credential ID to the people who have it),
/// built under the folder's lock the first time it's needed and built again when the folder's files changed some other way (a
/// restore). Only a save that adds IDs the person didn't have looks at the index; it refuses one another person has, checked and
/// saved under that lock, so two saves can't both add it. Other saves (a removal, a sign-in's counter) touch only the person's
/// own file, and keep the index up to date when it's built. The lock and the index belong to the folder, not to one store, so a
/// second store opened on the same folder (settings read again) shares them.
/// <para>
/// Building the index skips a file whose content is provably unusable (not valid, or can't be decrypted): none of its passkeys
/// can be used either. Any other failure to read the folder or a file (locked, access denied) fails the lookup, so nothing is
/// taken for free. An ID two people already had (from before it was checked) stays taken until the last of them removes it.
/// </para>
/// </remarks>
/// <param name="load">The file's content in clear, or null when there's none.</param>
/// <param name="save">Writes a file in one step, making its folder.</param>
public sealed class FilePasskeyStore(string folder, Func<string, byte[]?> load, Action<string, byte[]> save) : IPasskeyStore
{
    private const int Version = 1;
    private const string Extension = ".bin";

    private static readonly ConcurrentDictionary<string, Folder> Folders =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private readonly Folder _folder = Folders.GetOrAdd(Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder)), _ => new Folder());

    private sealed record Stored(int Version, Guid User, IReadOnlyList<Passkey> Passkeys);

    // A file as the folder listing shows it, to notice it changed without reading it.
    private readonly record struct Seen(long Length, long Written);

    // What one folder's stores share.
    private sealed class Folder
    {
        public Lock Gate { get; } = new();

        /// <summary>Credential ID to the people who have it, or null until built.</summary>
        public Dictionary<string, HashSet<Guid>>? Index { get; set; }

        /// <summary>Each file as it was when the index was last right.</summary>
        public Dictionary<string, Seen>? Files { get; set; }
    }

    public Task<IReadOnlyList<Passkey>> ReadAsync(Guid user, CancellationToken cancellationToken) =>
        Task.Run(() => Read(user), cancellationToken);

    public Task WriteAsync(Guid user, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(passkeys);
        return Task.Run(() =>
        {
            var path = FileFor(user);
            lock (_folder.Gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var had = Usable(user).Select(passkey => passkey.Id).ToHashSet(StringComparer.Ordinal);
                var adds = passkeys.Select(passkey => passkey.Id).Where(id => !had.Contains(id)).ToList();
                if (adds.Count > 0)
                {
                    var index = IndexNow();
                    if (adds.Any(id => index.TryGetValue(id, out var owners) && owners.Any(owner => owner != user)))
                    {
                        throw new PasskeyIdTakenException();
                    }
                }

                cancellationToken.ThrowIfCancellationRequested();
                if (passkeys.Count > 0)
                {
                    save(path, JsonSerializer.SerializeToUtf8Bytes(new Stored(Version, user, passkeys)));
                }
                else if (File.Exists(path))
                {
                    File.Delete(path);
                }

                Saved(user, path, passkeys);
            }
        }, cancellationToken);
    }

    public Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            lock (_folder.Gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return IndexNow().ContainsKey(credentialId);
            }
        }, cancellationToken);

    // Under the lock, after a save: the index (when built) gets the person's IDs as they are now, and the file's new listing.
    private void Saved(Guid user, string path, IReadOnlyList<Passkey> passkeys)
    {
        if (_folder.Index is not { } index || _folder.Files is not { } files)
        {
            return;
        }

        foreach (var (id, owners) in index.ToList())
        {
            if (owners.Remove(user) && owners.Count == 0)
            {
                index.Remove(id);
            }
        }

        foreach (var passkey in passkeys)
        {
            Own(index, passkey.Id, user);
        }

        var name = Path.GetFileName(path);
        var file = new FileInfo(path);
        if (file.Exists)
        {
            files[name] = new Seen(file.Length, file.LastWriteTimeUtc.Ticks);
        }
        else
        {
            files.Remove(name);
        }
    }

    private static void Own(Dictionary<string, HashSet<Guid>> index, string id, Guid user)
    {
        if (!index.TryGetValue(id, out var owners))
        {
            index[id] = owners = [];
        }

        owners.Add(user);
    }

    // Under the lock. The index as the files are now: kept when the listing shows nothing changed them since, built again
    // otherwise. Throws, leaving no index, when the folder or a file can't be read for a reason other than its content.
    private Dictionary<string, HashSet<Guid>> IndexNow()
    {
        var listed = Listing();
        if (_folder.Index is { } kept && _folder.Files is { } known && known.Count == listed.Count &&
            listed.All(file => known.TryGetValue(file.Key, out var seen) && seen == file.Value))
        {
            return kept;
        }

        _folder.Index = null;
        _folder.Files = null;
        var index = new Dictionary<string, HashSet<Guid>>(StringComparer.Ordinal);
        foreach (var name in listed.Keys)
        {
            if (!Guid.TryParseExact(Path.GetFileNameWithoutExtension(name), "D", out var user))
            {
                continue;
            }

            foreach (var passkey in Usable(user))
            {
                Own(index, passkey.Id, user);
            }
        }

        _folder.Index = index;
        _folder.Files = listed;
        return index;
    }

    // The folder's files from its listing (nothing is read or decrypted). Only a folder that isn't there counts as empty.
    private Dictionary<string, Seen> Listing()
    {
        var files = new Dictionary<string, Seen>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        try
        {
            foreach (var file in new DirectoryInfo(folder).EnumerateFiles("*" + Extension))
            {
                files[file.Name] = new Seen(file.Length, file.LastWriteTimeUtc.Ticks);
            }
        }
        catch (DirectoryNotFoundException)
        {
            files.Clear();
        }

        return files;
    }

    // A person's passkeys, or none when the file's content is provably unusable. Anything else (I/O, access) is thrown.
    private IReadOnlyList<Passkey> Usable(Guid user)
    {
        try
        {
            return Read(user);
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException)
        {
            return [];
        }
    }

    private IReadOnlyList<Passkey> Read(Guid user)
    {
        if (load(FileFor(user)) is not { } bytes)
        {
            return [];
        }

        Stored? stored;
        try
        {
            stored = JsonSerializer.Deserialize<Stored>(bytes);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("The stored passkeys can't be read.", ex);
        }

        // The ID is inside too, so a file renamed to someone else's gives them nothing.
        return stored is { Version: Version, Passkeys: { } passkeys } && stored.User == user &&
               passkeys.All(passkey => passkey is { Id.Length: > 0, PublicKey.Length: > 0, Name: not null, SiteId: not null })
            ? passkeys
            : throw new InvalidDataException("The stored passkeys can't be read.");
    }

    private string FileFor(Guid user) => Path.Combine(folder, user.ToString("D", CultureInfo.InvariantCulture) + Extension);
}
