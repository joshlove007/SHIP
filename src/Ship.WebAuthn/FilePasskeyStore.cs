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
/// A credential ID is a key across every file. The folder keeps an index of them (credential ID to the people who have it, and
/// each person's IDs), built under the folder's lock the first time it's needed and built again when the folder's files changed
/// some other way: each lookup compares every file's name, size, write time and a hash of its bytes with what the index was
/// built from. (SHIP's own restore runs with the broker stopped, so the broker starts with a fresh index anyway.) Only a save that adds IDs the person didn't have looks at the index; it refuses one another person has, checked and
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
    private readonly record struct Seen(long Length, long Written, string Hash);

    // What one folder's stores share.
    private sealed class Folder
    {
        public Lock Gate { get; } = new();

        /// <summary>Credential ID to the people who have it, or null until built.</summary>
        public Dictionary<string, HashSet<Guid>>? Index { get; set; }

        /// <summary>Each person's IDs in <see cref="Index"/>, so a save touches only that person's entries.</summary>
        public Dictionary<Guid, HashSet<string>>? ByUser { get; set; }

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
                // Another process on the same folder (a second broker) takes the same lock file, so the check and the save are
                // one step for every process, not only this one.
                using var across = LockAcrossProcesses(cancellationToken);
                // Removing them all (a reset) never reads the file first: it only has to go.
                var had = passkeys.Count == 0 ? [] : Usable(user).Select(passkey => passkey.Id).ToHashSet(StringComparer.Ordinal);
                var adds = passkeys.Select(passkey => passkey.Id).Where(id => !had.Contains(id)).ToList();
                if (adds.Count > 0)
                {
                    var index = IndexNow(strict: true);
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
                else
                {
                    try
                    {
                        // Deleting a file that isn't there is fine; only a missing folder says so.
                        File.Delete(path);
                    }
                    catch (DirectoryNotFoundException)
                    {
                        return;
                    }
                }

                Saved(user, path, passkeys);
            }
        }, cancellationToken);
    }

    public Task<IReadOnlyList<Passkey>> AddAsync(Guid user, Passkey passkey, int maxPerAccount, bool requireEmpty, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(passkey);
        return Task.Run<IReadOnlyList<Passkey>>(() =>
        {
            var path = FileFor(user);
            lock (_folder.Gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var across = LockAcrossProcesses(cancellationToken);
                // The account's list as it is now, under both locks: another process may have added to it since it was read.
                var own = Read(user);
                if (requireEmpty && own.Count > 0)
                {
                    throw new PasskeyListNotEmptyException();
                }

                if (own.Count >= maxPerAccount || own.Any(existing => existing.Id == passkey.Id) || IndexNow(strict: true).ContainsKey(passkey.Id))
                {
                    throw new PasskeyIdTakenException();
                }

                IReadOnlyList<Passkey> all = [.. own, passkey];
                cancellationToken.ThrowIfCancellationRequested();
                save(path, JsonSerializer.SerializeToUtf8Bytes(new Stored(Version, user, all)));
                Saved(user, path, all);
                return all;
            }
        }, cancellationToken);
    }

    public Task<IReadOnlyList<Passkey>> RemoveAsync(Guid user, string credentialId, CancellationToken cancellationToken) =>
        Change(user, own => [.. own.Where(passkey => passkey.Id != credentialId)], cancellationToken);

    public async Task<bool> RecordUseAsync(Guid user, Passkey used, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(used);
        var found = false;
        await Change(user, own =>
        {
            found = own.Any(passkey => passkey.Id == used.Id);
            return found ? [.. own.Select(passkey => passkey.Id == used.Id ? used : passkey)] : null;
        }, cancellationToken);
        return found;
    }

    // One change to a person's list as it is now, under both locks. The change gives the new list, or null for none.
    private Task<IReadOnlyList<Passkey>> Change(Guid user, Func<IReadOnlyList<Passkey>, IReadOnlyList<Passkey>?> change, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var path = FileFor(user);
            lock (_folder.Gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var across = LockAcrossProcesses(cancellationToken);
                var own = Read(user);
                if (change(own) is not { } changed || (changed.Count == own.Count && changed.SequenceEqual(own)))
                {
                    return own;
                }

                cancellationToken.ThrowIfCancellationRequested();
                if (changed.Count > 0)
                {
                    save(path, JsonSerializer.SerializeToUtf8Bytes(new Stored(Version, user, changed)));
                }
                else
                {
                    File.Delete(path);
                }

                Saved(user, path, changed);
                return changed;
            }
        }, cancellationToken);

    public Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            lock (_folder.Gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                // A quick answer for registration from the index as built; the save checks every file again and has the last word.
                var index = _folder.Index ?? IndexNow();
                if (!index.TryGetValue(credentialId, out var owners))
                {
                    return false;
                }

                // Taken by the index: read just those people's files again, in case another process removed it meanwhile. Only
                // the answer changes; the index is left for the save's full check to bring up to date.
                return owners.ToList().Any(owner => Usable(owner).Any(passkey => passkey.Id == credentialId));
            }
        }, cancellationToken);

    // Under the lock, after a save: the index (when built) gets the person's IDs as they are now, and the file's new listing.
    private void Saved(Guid user, string path, IReadOnlyList<Passkey> passkeys)
    {
        if (_folder.Index is null || _folder.Files is not { } files)
        {
            return;
        }

        Resync(user, passkeys);

        var name = Path.GetFileName(path);
        var file = new FileInfo(path);
        try
        {
            if (file.Exists)
            {
                files[name] = SeenOf(file);
            }
            else
            {
                files.Remove(name);
            }
        }
#pragma warning disable CA1031 // Saved; only the record of how it looks is missing, so the next lookup builds the index again.
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
#pragma warning restore CA1031
        {
            ForgetIndex();
        }
    }

    // Under the lock: one person's entries in the index set to what their file holds now.
    private void Resync(Guid user, IReadOnlyList<Passkey> passkeys)
    {
        if (_folder.Index is not { } index || _folder.ByUser is not { } byUser)
        {
            return;
        }

        if (byUser.Remove(user, out var old))
        {
            foreach (var id in old)
            {
                if (index.TryGetValue(id, out var owners) && owners.Remove(user) && owners.Count == 0)
                {
                    index.Remove(id);
                }
            }
        }

        foreach (var passkey in passkeys)
        {
            Own(index, byUser, passkey.Id, user);
        }
    }

    private void ForgetIndex()
    {
        _folder.Index = null;
        _folder.ByUser = null;
        _folder.Files = null;
    }

    private static void Own(Dictionary<string, HashSet<Guid>> index, Dictionary<Guid, HashSet<string>> byUser, string id, Guid user)
    {
        if (!index.TryGetValue(id, out var owners))
        {
            index[id] = owners = [];
        }

        owners.Add(user);
        if (!byUser.TryGetValue(user, out var ids))
        {
            byUser[user] = ids = new HashSet<string>(StringComparer.Ordinal);
        }

        ids.Add(id);
    }

    private static Seen SeenOf(FileInfo file) =>
        new(file.Length, file.LastWriteTimeUtc.Ticks, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file.FullName))));

    // Under the lock. The index as the files are now: kept when the listing shows nothing changed them since, built again
    // otherwise. Throws, leaving no index, when the folder or a file can't be read for a reason other than its content.
    /// <param name="strict">
    /// For an add: a file whose content can't be read or decrypted fails the check instead of being skipped, since its IDs
    /// can't be known.
    /// </param>
    private Dictionary<string, HashSet<Guid>> IndexNow(bool strict = false)
    {
        Dictionary<string, Seen> listed;
        try
        {
            listed = Listing();
        }
        catch
        {
            // Nothing known to be right any more: the next lookup lists and reads again.
            ForgetIndex();
            throw;
        }

        if (!strict && _folder.Index is { } kept && _folder.Files is { } known && known.Count == listed.Count &&
            listed.All(file => known.TryGetValue(file.Key, out var seen) && seen == file.Value))
        {
            return kept;
        }

        ForgetIndex();
        var index = new Dictionary<string, HashSet<Guid>>(StringComparer.Ordinal);
        var byUser = new Dictionary<Guid, HashSet<string>>();
        var fingerprints = new Dictionary<string, Seen>(listed, listed.Comparer);
        foreach (var name in listed.Keys)
        {
            if (!Guid.TryParseExact(Path.GetFileNameWithoutExtension(name), "D", out var user))
            {
                continue;
            }

            IReadOnlyList<Passkey> passkeys;
            try
            {
                passkeys = Read(user);
            }
            catch (Exception ex) when (ex is InvalidDataException or CryptographicException)
            {
                if (strict)
                {
                    throw new IOException("A stored passkey file can't be read, so it isn't known which IDs it holds.", ex);
                }

                // Skipped for a lookup, with no fingerprint kept: every later check reads it again.
                fingerprints.Remove(name);
                continue;
            }

            foreach (var passkey in passkeys)
            {
                Own(index, byUser, passkey.Id, user);
            }
        }

        _folder.Index = index;
        _folder.ByUser = byUser;
        _folder.Files = fingerprints;
        return index;
    }

    // The folder's files: name, size, write time and a hash of the stored bytes (read, never decrypted). Only a folder that
    // isn't there counts as empty; a file that can't be read fails the lookup.
    private Dictionary<string, Seen> Listing()
    {
        var files = new Dictionary<string, Seen>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        try
        {
            // Only files named for an account: anything else in the folder is never read or hashed.
            foreach (var file in new DirectoryInfo(folder).EnumerateFiles("*" + Extension)
                         .Where(file => Guid.TryParseExact(Path.GetFileNameWithoutExtension(file.Name), "D", out _)))
            {
                files[file.Name] = SeenOf(file);
            }
        }
        catch (DirectoryNotFoundException)
        {
            files.Clear();
        }

        return files;
    }

    /// <summary>How long a save waits for another process's save on the same folder before it gives up.</summary>
    internal static readonly TimeSpan CrossProcessWait = TimeSpan.FromSeconds(2);

    // An exclusive lock file beside the folder (the folder may not exist yet; its parent, the data folder, does). .NET takes
    // FileShare.None as an OS lock on Windows and Linux alike, so a second process's store waits for it, briefly.
    private FileStream LockAcrossProcesses(CancellationToken cancellationToken)
    {
        var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder)) + ".lock";
        var until = DateTime.UtcNow + CrossProcessWait;
        while (true)
        {
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.None);
            }
            catch (IOException ex) when (ex is not (DirectoryNotFoundException or FileNotFoundException) && DateTime.UtcNow < until)
            {
                cancellationToken.WaitHandle.WaitOne(TimeSpan.FromMilliseconds(50));
                cancellationToken.ThrowIfCancellationRequested();
            }
        }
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
