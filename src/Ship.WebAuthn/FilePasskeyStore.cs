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
/// A credential ID is a key across every file. The folder keeps an index of them (credential ID to person), built under the
/// folder's lock the first time it's needed and updated by every save, and built again when the folder's files changed some
/// other way (a restore). A save that brings in an ID another person has is refused, checked and saved under that lock, so two
/// saves can't both bring it in. The lock and the index belong to the folder, not to one store, so a second store opened on the
/// same folder (settings read again) shares them.
/// <para>
/// Building the index skips a file whose content is provably unusable (not valid, or can't be decrypted): none of its passkeys
/// can be used either. Any other failure to read one (locked, access denied) fails the lookup, so nothing is taken for free.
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

    // What one folder's stores share.
    private sealed class Folder
    {
        public Lock Gate { get; } = new();

        /// <summary>Credential ID to person, or null until built.</summary>
        public Dictionary<string, Guid>? Index { get; set; }

        /// <summary>What the folder's files looked like when the index was last right, to notice changes made some other way.</summary>
        public string? Stamp { get; set; }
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
                var index = IndexNow();
                if (passkeys.Any(passkey => index.TryGetValue(passkey.Id, out var owner) && owner != user))
                {
                    throw new PasskeyIdTakenException();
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

                foreach (var id in index.Where(entry => entry.Value == user).Select(entry => entry.Key).ToList())
                {
                    index.Remove(id);
                }

                foreach (var passkey in passkeys)
                {
                    index[passkey.Id] = user;
                }

                _folder.Stamp = StampNow();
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

    // Under the lock. The index as the files are now: kept when nothing changed them since, built again otherwise. Throws,
    // leaving no index, when a file can't be read for a reason other than its content.
    private Dictionary<string, Guid> IndexNow()
    {
        var stamp = StampNow();
        if (_folder.Index is { } kept && _folder.Stamp == stamp)
        {
            return kept;
        }

        _folder.Index = null;
        var index = new Dictionary<string, Guid>(StringComparer.Ordinal);
        foreach (var user in Users())
        {
            foreach (var passkey in Usable(user))
            {
                index.TryAdd(passkey.Id, user);
            }
        }

        _folder.Index = index;
        _folder.Stamp = stamp;
        return index;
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

    private IEnumerable<Guid> Users() =>
        Directory.Exists(folder)
            ? Directory.EnumerateFiles(folder, "*" + Extension)
                .Select(path => Guid.TryParseExact(Path.GetFileNameWithoutExtension(path), "D", out var user) ? user : Guid.Empty)
                .Where(user => user != Guid.Empty)
            : [];

    // Each file's name, size and last write, from the folder listing only (nothing is read or decrypted).
    private string StampNow()
    {
        if (!Directory.Exists(folder))
        {
            return string.Empty;
        }

        return string.Join('|', new DirectoryInfo(folder).EnumerateFiles("*" + Extension)
            .OrderBy(file => file.Name, StringComparer.Ordinal)
            .Select(file => string.Create(CultureInfo.InvariantCulture, $"{file.Name}:{file.Length}:{file.LastWriteTimeUtc.Ticks}")));
    }

    private string FileFor(Guid user) => Path.Combine(folder, user.ToString("D", CultureInfo.InvariantCulture) + Extension);
}
