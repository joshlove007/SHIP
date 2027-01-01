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
/// A credential ID is a key across every file. Every save that adds an ID the person didn't have reads every file again, under
/// the folder's lock and a lock file other processes (a second broker) take too, and refuses one another person has: the check
/// and the save are one step, so two saves can't both add it. Registration's earlier, quick answer comes from an index of the
/// IDs (credential ID to the people who have it), built the first time it's needed, rebuilt by every such full read and kept
/// up by this process's own saves. It can be behind another process's saves; the full read at the save has the last word. The
/// lock and the index belong to the folder, not to one store, so a second store opened on the same folder shares them.
/// <para>
/// The quick answer skips a file whose content is provably unusable (not valid, or can't be decrypted): none of its passkeys can
/// be used either. The save's full read fails instead, since that file's IDs can't be known, and says whose file it is. Any other
/// failure to read the folder or a file (locked, access denied) fails both, so nothing is taken for free. An ID two people
/// already had (from before it was checked) stays taken until the last of them removes it.
/// </para>
/// </remarks>
/// <param name="load">The file's content in clear, or null when there's none.</param>
/// <param name="save">Writes a file in one step, making its folder.</param>
/// <param name="createFolder">Makes the folder with the host's usual permissions, before the first save takes its lock.</param>
public sealed class FilePasskeyStore(string folder, Func<string, byte[]?> load, Action<string, byte[]> save, Action? createFolder = null) : IPasskeyStore
{
    private const int Version = 1;
    private const string Extension = ".bin";

    /// <summary>
    /// The lock file every process takes for a save, inside the folder itself, so two paths to the same folder share it. Its
    /// name starts with a dot, which a backup never takes, and isn't an account's.
    /// </summary>
    public const string LockName = ".lock";

    private static readonly ConcurrentDictionary<string, Folder> Folders =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private readonly Folder _folder = Folders.GetOrAdd(Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder)), _ => new Folder());

    private sealed record Stored(int Version, Guid User, IReadOnlyList<Passkey> Passkeys);

    // What one folder's stores share.
    private sealed class Folder
    {
        public Lock Gate { get; } = new();

        /// <summary>Credential ID to the people who have it, or null until built.</summary>
        public Dictionary<string, HashSet<Guid>>? Index { get; set; }

        /// <summary>Each person's IDs in <see cref="Index"/>, so a save touches only that person's entries.</summary>
        public Dictionary<Guid, HashSet<string>>? ByUser { get; set; }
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
                // A reset with no folder has nothing to remove, so it never makes one.
                using var across = LockAcrossProcesses(create: passkeys.Count > 0, cancellationToken);
                if (across is null)
                {
                    // No folder, so nothing to remove; and without the lock the file is never touched.
                    return;
                }

                // Removing them all (a reset) never reads the file first: it only has to go.
                var had = passkeys.Count == 0 ? [] : Usable(user).Select(passkey => passkey.Id).ToHashSet(StringComparer.Ordinal);
                var adds = passkeys.Select(passkey => passkey.Id).Where(id => !had.Contains(id)).ToList();
                if (adds.Count > 0)
                {
                    var index = Scan(strict: true);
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

                Resync(user, passkeys);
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
                using var across = LockAcrossProcesses(create: true, cancellationToken);
                // The account's list as it is now, under both locks: another process may have added to it since it was read.
                var own = Read(user);
                // The same one again is a duplicate whatever else is true, so it gets that answer.
                if (own.Any(existing => existing.Id == passkey.Id))
                {
                    throw new PasskeyIdTakenException();
                }

                if (requireEmpty && own.Count > 0)
                {
                    throw new PasskeyListNotEmptyException();
                }

                if (own.Count >= maxPerAccount || Scan(strict: true).ContainsKey(passkey.Id))
                {
                    throw new PasskeyIdTakenException();
                }

                IReadOnlyList<Passkey> all = [.. own, passkey];
                cancellationToken.ThrowIfCancellationRequested();
                save(path, JsonSerializer.SerializeToUtf8Bytes(new Stored(Version, user, all)));
                Resync(user, all);
                return all;
            }
        }, cancellationToken);
    }

    public Task<IReadOnlyList<Passkey>> RemoveAsync(Guid user, Passkey checkedOne, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(checkedOne);
        return Change(user, own =>
            own.Any(passkey => passkey.Id == checkedOne.Id && !PasskeyUse.SameAsChecked(passkey, checkedOne))
                ? throw new PasskeyChangedException()
                : [.. own.Where(passkey => passkey.Id != checkedOne.Id)], cancellationToken);
    }

    public async Task<bool> RecordUseAsync(Guid user, Passkey used, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(used);
        var found = false;
        await Change(user, own =>
        {
            found = own.Any(passkey => PasskeyUse.Merge(passkey, used) is not null);
            return found ? [.. own.Select(passkey => PasskeyUse.Merge(passkey, used) ?? passkey)] : null;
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
                // No folder means no list, so nothing to change and nothing to make.
                using var across = LockAcrossProcesses(create: false, cancellationToken);
                if (across is null)
                {
                    // No folder, so no list; and without the lock the file is never touched.
                    return [];
                }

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

                Resync(user, changed);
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
                var index = _folder.Index ?? Scan(strict: false);
                if (!index.TryGetValue(credentialId, out var owners))
                {
                    return false;
                }

                // Taken by the index: read just those people's files again, in case another process removed it meanwhile. Only
                // the answer changes; the index is left for the save's full check to bring up to date.
                return owners.ToList().Any(owner => Checked(owner, () => Usable(owner)).Any(passkey => passkey.Id == credentialId));
            }
        }, cancellationToken);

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

    // Under the lock: every file read again and the index built from them. Throws, leaving no index, when the folder or a
    // file can't be read for a reason other than its content.
    /// <param name="strict">
    /// For an add: a file whose content can't be read or decrypted fails the check instead of being skipped, since its IDs
    /// can't be known.
    /// </param>
    private Dictionary<string, HashSet<Guid>> Scan(bool strict)
    {
        ForgetIndex();
        var index = new Dictionary<string, HashSet<Guid>>(StringComparer.Ordinal);
        var byUser = new Dictionary<Guid, HashSet<string>>();
        foreach (var user in Accounts())
        {
            IReadOnlyList<Passkey> passkeys;
            try
            {
                passkeys = Checked(user, () => Read(user));
            }
            catch (Exception ex) when (ex is InvalidDataException or CryptographicException)
            {
                if (strict)
                {
                    throw new PasskeyFileUnreadableException(user, FileFor(user), ex);
                }

                continue;
            }

            foreach (var passkey in passkeys)
            {
                Own(index, byUser, passkey.Id, user);
            }
        }

        _folder.Index = index;
        _folder.ByUser = byUser;
        return index;
    }

    // The accounts with a file in the folder. Only files named for an account count; only a folder that isn't there is empty.
    private List<Guid> Accounts()
    {
        try
        {
            return [.. new DirectoryInfo(folder).EnumerateFiles("*" + Extension)
                .Select(file => Guid.TryParseExact(Path.GetFileNameWithoutExtension(file.Name), "D", out var user) ? user : Guid.Empty)
                .Where(user => user != Guid.Empty)];
        }
        catch (DirectoryNotFoundException)
        {
            return [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new PasskeyLookupException(folder, ex, isFolder: true);
        }
    }

    // A read of someone's file for the store-wide check: a failure to get at it (locked, access denied) names the file.
    private T Checked<T>(Guid user, Func<T> read)
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new PasskeyLookupException(FileFor(user), ex, isFolder: false);
        }
    }

    /// <summary>How long a save waits for another process's save on the same folder before it gives up.</summary>
    internal static readonly TimeSpan CrossProcessWait = TimeSpan.FromSeconds(2);

    // An exclusive lock file in the folder. .NET takes FileShare.None as an OS lock on Windows and Linux alike, so a second
    // process's store waits for it, briefly. With no folder yet, a save makes it first (the host's way, with its permissions).
    // Anything else opens the lock as it is and gets null only when the folder isn't there; the caller then stops.
    private FileStream? LockAcrossProcesses(bool create, CancellationToken cancellationToken)
    {
        if (create && !Directory.Exists(folder))
        {
            (createFolder ?? (() => Directory.CreateDirectory(folder)))();
        }

        var path = Path.Combine(folder, LockName);
        var until = Environment.TickCount64 + (long)CrossProcessWait.TotalMilliseconds;
        while (true)
        {
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.None);
            }
            catch (DirectoryNotFoundException) when (!create)
            {
                return null;
            }
            catch (IOException ex) when (ex is not (DirectoryNotFoundException or FileNotFoundException) && Environment.TickCount64 < until)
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

    // Errors name the file, for the log; what a caller is told never does.
    private IReadOnlyList<Passkey> Read(Guid user)
    {
        var path = FileFor(user);
        byte[]? bytes;
        try
        {
            bytes = load(path);
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException($"The stored passkeys in {path} can't be decrypted.", ex);
        }

        if (bytes is null)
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
            throw new InvalidDataException($"The stored passkeys in {path} can't be read.", ex);
        }

        // The ID is inside too, so a file renamed to someone else's gives them nothing.
        return stored is { Version: Version, Passkeys: { } passkeys } && stored.User == user &&
               passkeys.All(passkey => passkey is { Id.Length: > 0, PublicKey.Length: > 0, Name: not null, SiteId: not null })
            ? passkeys
            : throw new InvalidDataException($"The stored passkeys in {path} can't be read.");
    }

    private string FileFor(Guid user) => Path.Combine(folder, user.ToString("D", CultureInfo.InvariantCulture) + Extension);
}
