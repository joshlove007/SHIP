using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Mail;

namespace Ship.Broker.Core.Sessions;

/// <summary>
/// How a host keeps the ticket key file: where, how its content is protected at rest, and how a new file gets its
/// permissions. On a DC: DPAPI for the machine, SYSTEM and Administrators only. In direct LDAP mode: the portal's key folder.
/// </summary>
/// <param name="Path">The key file. Its folder must exist.</param>
public sealed record TicketKeyFileStorage(string Path)
{
    /// <summary>Encrypts the key file's content before it's written; by default written as it is.</summary>
    public Func<byte[], byte[]> Protect { get; init; } = static plain => (byte[])plain.Clone();

    /// <summary>Decrypts what was read; throws <see cref="CryptographicException"/> when it can't.</summary>
    public Func<byte[], byte[]> Unprotect { get; init; } = static stored => (byte[])stored.Clone();

    /// <summary>Creates a new, empty file (never an existing one) with its final permissions; null for the folder's own.</summary>
    public Func<string, Stream>? CreateFile { get; init; }

    /// <summary>Runs on the key file once it's in place (for example to apply its permissions again).</summary>
    public Action<string>? Secure { get; init; }
}

/// <summary>
/// Session ticket keys kept in a file (<see cref="TicketKeyFileStorage"/>), so a restart or an upgrade of the broker doesn't
/// sign everyone out. The file holds the current key and, after a rotation (<see cref="Rotate"/>), the previous one, which
/// still verifies what it signed until that expires. A running broker reads the file again every few seconds and picks up a
/// rotation made by <c>ship-broker sessions rotate-key</c>.
/// </summary>
/// <remarks>
/// Every change to the file (creating it, setting a damaged one aside, rotating) happens under a lock file of its own
/// (<c>.lock</c> next to it) and reads the file again first, so two processes never make two different keys: a new file is
/// also only ever created where none exists (never moved over one), then read back. A file that is there but can't be
/// decrypted or isn't a key file is set aside as <c>.bad-&lt;time&gt;</c>, never overwritten, and a new key is made: everyone
/// signs in again (event 5232). A file that can't be opened at all (permissions, another program holding it) is left
/// alone and nothing is signed or accepted until it can be read (event 5233); a broker already running keeps its keys.
/// </remarks>
public sealed partial class TicketKeyFile : ITicketKey
{
    /// <summary>How often a running broker looks at the file for a rotation.</summary>
    public static readonly TimeSpan RecheckInterval = TimeSpan.FromSeconds(5);

    /// <summary>How long a change waits for another process holding the lock.</summary>
    internal static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(10);

    private const byte FormatVersion = 1;
    private const int MaxStoredLength = 4096;

    private readonly TicketKeyFileStorage _storage;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly Lock _gate = new();
    private TicketKeys? _keys;
    private byte[]? _stored;
    // A monotonic timestamp, so moving the clock back can't hold off the next look at the file.
    private long _checkedAt;
    private bool _unreadableLogged;

    public TicketKeyFile(TicketKeyFileStorage storage, TimeProvider time, ILogger<TicketKeyFile> logger)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentException.ThrowIfNullOrEmpty(storage.Path);
        _storage = storage;
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public string Path => _storage.Path;

    public TicketKeys Keys
    {
        get
        {
            lock (_gate)
            {
                var now = _time.GetTimestamp();
                if (_keys is null || _time.GetElapsedTime(_checkedAt, now) >= RecheckInterval)
                {
                    Refresh(now);
                }

                return _keys!;
            }
        }
    }

    /// <summary>
    /// Moves the current key to previous and makes a new current one, so tickets signed before keep working until they expire
    /// and new ones use the new key. A second rotation drops the key the first one kept: everyone signs in again. Creates the
    /// file when there is none.
    /// </summary>
    /// <returns>True when there was a key to keep as the previous one; false when the file was created.</returns>
    /// <exception cref="InvalidOperationException">The file can't be read or is damaged; it's left as it is.</exception>
    public bool Rotate()
    {
        lock (_gate)
        {
            using (AcquireLock())
            {
                var stored = ReadStored();
                if (stored is null)
                {
                    Install(CreateNew(), _time.GetTimestamp());
                    return false;
                }

                if (Parse(stored) is not { } keys)
                {
                    throw new InvalidOperationException($"{Path} is damaged, so it wasn't rotated. Restart the broker: it sets the file aside and makes a new key (everyone signs in again).");
                }

                var rotated = Serialize(new TicketKeys(RandomNumberGenerator.GetBytes(TicketKeys.KeyLength), keys.Current));
                StagedFile.Write(Path, rotated, _storage.CreateFile, _storage.Secure);
                Install(ReadBack(), _time.GetTimestamp());
                return true;
            }
        }
    }

    private void Refresh(long now)
    {
        try
        {
            var stored = ReadStored();
            if (stored is not null && _stored is not null && stored.AsSpan().SequenceEqual(_stored))
            {
                _checkedAt = now;
                _unreadableLogged = false;
                return;
            }

            var previous = _keys;
            var (keys, bytes, created) = stored is not null && Parse(stored) is { } parsed ? (parsed, stored, false) : Repair();
            _keys = keys;
            _stored = bytes;
            _checkedAt = now;
            _unreadableLogged = false;
            if (!created && previous is not null && !keys.Current.Span.SequenceEqual(previous.Current.Span))
            {
                var kept = keys.Previous is { } before && before.Span.SequenceEqual(previous.Current.Span);
                LogRotated(_logger, Path, kept ? "sessions signed before keep working until they expire" : "sessions signed before end: everyone signs in again");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (!_unreadableLogged)
            {
                _unreadableLogged = true;
                LogUnreadable(_logger, ex, Path, _keys is null
                    ? "nobody can sign in, and sessions aren't accepted, until it can be read"
                    : "the keys read before stay in use until it can be read again");
            }

            if (_keys is not null)
            {
                // Same keys, not weaker ones; a rotation waits until the file can be read again.
                _checkedAt = now;
                return;
            }

            throw new InvalidOperationException($"The session ticket key file {Path} can't be read: {ex.Message}", ex);
        }
    }

    /// <summary>
    /// Under the lock: reads the file again (another process may have fixed or created it meanwhile), sets a damaged one aside
    /// and makes a new key where there is none.
    /// </summary>
    /// <returns>The keys, and whether they're a new key made here.</returns>
    private (TicketKeys Keys, byte[] Stored, bool Created) Repair()
    {
        using (AcquireLock())
        {
            var stored = ReadStored();
            if (stored is not null)
            {
                if (Parse(stored) is { } keys)
                {
                    return (keys, stored, false);
                }

                var backup = SetAside();
                LogDamaged(_logger, Path, backup);
            }

            var created = CreateNew();
            LogCreated(_logger, Path);
            return (created.Keys, created.Stored, true);
        }
    }

    /// <summary>Creates the file with a new key, only where none exists, then reads back what's there.</summary>
    private (TicketKeys Keys, byte[] Stored) CreateNew()
    {
        var content = Serialize(new TicketKeys(RandomNumberGenerator.GetBytes(TicketKeys.KeyLength)));
        var staging = $"{Path}.{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}.tmp";
        try
        {
            using (var stream = _storage.CreateFile?.Invoke(staging) ?? new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(content);
            }

            try
            {
                File.Move(staging, Path, overwrite: false);
                _storage.Secure?.Invoke(Path);
            }
            catch (IOException) when (File.Exists(Path))
            {
                // Someone else made one first: theirs is the key.
            }
        }
        finally
        {
            DeleteQuietly(staging);
        }

        return ReadBack();
    }

    private (TicketKeys Keys, byte[] Stored) ReadBack()
    {
        var stored = ReadStored() ?? throw new InvalidOperationException($"{Path} disappeared right after it was written.");
        return Parse(stored) is { } keys
            ? (keys, stored)
            : throw new InvalidOperationException($"{Path} can't be read back right after it was written.");
    }

    private void Install((TicketKeys Keys, byte[] Stored) read, long now)
    {
        _keys = read.Keys;
        _stored = read.Stored;
        _checkedAt = now;
    }

    /// <summary>Renames the damaged file, so its content is kept as it was, and returns the new name.</summary>
    private string SetAside()
    {
        var stamp = _time.GetUtcNow().ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        for (var attempt = 0; ; attempt++)
        {
            var backup = attempt == 0 ? $"{Path}.bad-{stamp}" : $"{Path}.bad-{stamp}-{attempt}";
            try
            {
                File.Move(Path, backup, overwrite: false);
                return backup;
            }
            catch (IOException) when (File.Exists(backup) && attempt < 100)
            {
                // That name is taken by an earlier one; try the next.
            }
        }
    }

    /// <returns>The file's bytes, or null when there is no file.</returns>
    private byte[]? ReadStored()
    {
        try
        {
            // Shared for writing and deleting too, so reading never stands in the way of a rotation replacing the file.
            using var stream = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[MaxStoredLength + 1];
            var length = 0;
            int read;
            while (length < buffer.Length && (read = stream.Read(buffer, length, buffer.Length - length)) > 0)
            {
                length += read;
            }

            return buffer[..length];
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }

    /// <summary>The keys in <paramref name="stored"/>, or null when it can't be decrypted or isn't a key file.</summary>
    private TicketKeys? Parse(byte[] stored)
    {
        if (stored.Length is 0 or > MaxStoredLength)
        {
            return null;
        }

        byte[] plain;
        try
        {
            plain = _storage.Unprotect(stored);
        }
        catch (CryptographicException)
        {
            return null;
        }

        try
        {
            // Version, how many keys (1 or 2), then the keys: current first.
            return plain switch
            {
                [FormatVersion, 1, .. var one] when one.Length == TicketKeys.KeyLength => new TicketKeys(one),
                [FormatVersion, 2, .. var two] when two.Length == 2 * TicketKeys.KeyLength =>
                    new TicketKeys(two.AsSpan(0, TicketKeys.KeyLength).ToArray(), two.AsSpan(TicketKeys.KeyLength).ToArray()),
                _ => null,
            };
        }
        finally
        {
            if (!ReferenceEquals(plain, stored))
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
    }

    private byte[] Serialize(TicketKeys keys)
    {
        var plain = new byte[2 + (keys.Previous is null ? 1 : 2) * TicketKeys.KeyLength];
        try
        {
            plain[0] = FormatVersion;
            plain[1] = (byte)(keys.Previous is null ? 1 : 2);
            keys.Current.Span.CopyTo(plain.AsSpan(2));
            keys.Previous?.Span.CopyTo(plain.AsSpan(2 + TicketKeys.KeyLength));
            var stored = _storage.Protect(plain);
            return ReferenceEquals(stored, plain) ? (byte[])plain.Clone() : stored;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>Holds the lock file open exclusively; waits up to <see cref="LockTimeout"/> for another process to let go.</summary>
    private FileStream AcquireLock()
    {
        var path = Path + ".lock";
        var deadline = Environment.TickCount64 + (long)LockTimeout.TotalMilliseconds;
        while (true)
        {
            try
            {
                // On Windows the lock file goes away with its last handle; elsewhere it stays (removing it there could let a
                // third process lock a new file while the second still holds the old one).
                return OperatingSystem.IsWindows()
                    ? new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose)
                    : new FileStream(path, new FileStreamOptions
                    {
                        Mode = FileMode.OpenOrCreate,
                        Access = FileAccess.ReadWrite,
                        Share = FileShare.None,
                        UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && Environment.TickCount64 < deadline)
            {
                // Held by another process (or, on Windows, being removed as it lets go).
                Thread.Sleep(25);
            }
        }
    }

    private static void DeleteQuietly(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Only a staging file left behind; the outcome is already decided.
        }
    }

    [LoggerMessage(EventId = 5230, Level = LogLevel.Warning, Message = "A new session ticket key was made in {Path}: there was none before (the first start of a version that keeps it, or the file was removed), so everyone signed in before signs in again.")]
    private static partial void LogCreated(ILogger logger, string path);

    [LoggerMessage(EventId = 5231, Level = LogLevel.Information, Message = "The session ticket key in {Path} was rotated: {Outcome}.")]
    private static partial void LogRotated(ILogger logger, string path, string outcome);

    [LoggerMessage(EventId = 5232, Level = LogLevel.Error, Message = "The session ticket key file {Path} can't be decrypted or isn't a key file, so it was set aside as {Backup} and a new key was made: everyone signs in again.")]
    private static partial void LogDamaged(ILogger logger, string path, string backup);

    [LoggerMessage(EventId = 5233, Level = LogLevel.Error, Message = "The session ticket key file {Path} can't be read, so it was left as it is and {Effect}. Check its permissions and what else has it open.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string path, string effect);
}
