using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Ship.Broker.Core.Sessions;

/// <summary>
/// Remembers which single-use tokens of one kind were used, until they would have expired anyway, so each works once even
/// across a restart of the broker. Kept in a file of <see cref="UsedTokenStorage"/> (or in memory without one), which holds
/// only a hash of each token's ID and its expiry. Checking and marking a token is one step, under a lock shared by every
/// process on the folder, and the file is replaced in one step: two uses at once never both pass.
/// </summary>
/// <remarks>
/// Nothing is ever taken as "not used" when it can't be known. A file that can't be opened refuses every token until it can.
/// One that can't be decrypted or isn't such a list, or is missing although it was made before the first token was issued
/// (<see cref="EnsureExists"/>), is started again, refusing every token issued until that moment (the person asks for a new one). A token whose use can't be saved is refused. At most <see cref="MaxEntries"/> are remembered;
/// past that, new uses are refused until older ones expire.
/// </remarks>
public sealed partial class UsedTokenList
{
    /// <summary>The most used tokens remembered at once.</summary>
    public const int MaxEntries = 10_000;

    /// <summary>How long a use waits for another process holding the lock.</summary>
    internal static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(5);

    private const int FormatVersion = 1;
    private const int MaxStoredLength = 4 * 1024 * 1024;

    private readonly UsedTokenStorage _storage;
    private readonly string _name;
    private readonly string _what;
    private readonly string? _path;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly int _capacity;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, long> _memory = new(StringComparer.Ordinal);
    // Tokens this instance claimed and that weren't spent or released yet: only those may be taken off the list again.
    private readonly Dictionary<string, long> _claimed = new(StringComparer.Ordinal);

    /// <param name="fileName">The list's file in <see cref="UsedTokenStorage.Folder"/>; also keeps its hashes apart from other lists'.</param>
    /// <param name="what">What the tokens are, for the log ("reset token").</param>
    public UsedTokenList(UsedTokenStorage storage, string fileName, string what, TimeProvider time, ILogger logger)
        : this(storage, fileName, what, time, logger, MaxEntries)
    {
    }

    internal UsedTokenList(UsedTokenStorage storage, string fileName, string what, TimeProvider time, ILogger logger, int capacity)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        ArgumentException.ThrowIfNullOrEmpty(what);
        _storage = storage;
        _name = fileName;
        _what = what;
        _path = storage.Folder is { } folder ? Path.Combine(folder, fileName) : null;
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _capacity = capacity;
    }

    /// <summary>Whether the list outlives the process; when false, a token must not outlive it either.</summary>
    public bool IsDurable => _path is not null;

    /// <summary>
    /// Marks the token <paramref name="id"/> used, in one step. Call <see cref="Spend"/> once it did what it's for, or
    /// <see cref="Release"/> when the attempt failed in a way the person can fix, to make it usable again.
    /// </summary>
    /// <returns>
    /// False when it was used before, was issued no later than the moment the list was last found damaged, the list can't
    /// be read or saved, or it is full.
    /// </returns>
    public bool TryClaim(string id, DateTimeOffset issuedAt, DateTimeOffset expiresAt)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        var key = Key(id);
        lock (_gate)
        {
            using var held = TryLock(out var locked);
            if (!locked || !TryLoad(out var list))
            {
                return false;
            }

            // Whole seconds on both sides: a token issued in the same second as the cutoff may be one that was used, so it's refused too.
            if (issuedAt.ToUnixTimeSeconds() <= list.NotBefore || list.Used.ContainsKey(key))
            {
                return false;
            }

            // Checked again under the lock: waiting for it may have let the token expire, and its use be pruned meanwhile.
            var at = _time.GetUtcNow();
            if (expiresAt <= at)
            {
                return false;
            }

            var now = at.ToUnixTimeSeconds();
            Prune(list.Used, now);
            Prune(_claimed, now);
            if (list.Used.Count >= _capacity)
            {
                LogFull(_logger, _what, _capacity);
                return false;
            }

            list.Used[key] = expiresAt.ToUnixTimeSeconds();
            if (!TrySave(list))
            {
                return false;
            }

            _claimed[key] = expiresAt.ToUnixTimeSeconds();
            return true;
        }
    }

    /// <summary>
    /// Makes the list when there is none, before a token is issued: from then on a missing list means it was lost, and
    /// <see cref="TryClaim"/> refuses every token issued before it found that out. Tokens issued from this second on pass.
    /// </summary>
    public void EnsureExists()
    {
        if (_path is null)
        {
            return;
        }

        lock (_gate)
        {
            if (File.Exists(_path))
            {
                return;
            }

            using var held = TryLock(out var locked);
            if (locked && !File.Exists(_path))
            {
                // A save that fails is logged; claims then refuse until the list can be made.
                if (TrySave(new UsedList(_time.GetUtcNow().ToUnixTimeSeconds() - 1, new Dictionary<string, long>(StringComparer.Ordinal))))
                {
                    LogCreated(_logger, _what, _path);
                }
            }
        }
    }

    /// <summary>The token claimed with <see cref="TryClaim"/> did what it's for: it stays used.</summary>
    public void Spend(string id)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        lock (_gate)
        {
            _claimed.Remove(Key(id));
        }
    }

    /// <summary>
    /// Makes a token claimed here with <see cref="TryClaim"/> (and not spent) usable again. When the list can't be read or
    /// saved it stays used: the person asks for a new one.
    /// </summary>
    public void Release(string id)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        var key = Key(id);
        lock (_gate)
        {
            if (!_claimed.Remove(key))
            {
                return;
            }

            using var held = TryLock(out var locked);
            if (locked && TryLoad(out var list) && list.Used.Remove(key))
            {
                Prune(list.Used, _time.GetUtcNow().ToUnixTimeSeconds());
                _ = TrySave(list);
            }
        }
    }

    // Only a hash of the ID is kept, with the list's name, so the same ID in two lists is two entries.
    private string Key(string id) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes($"{_name}\n{id}")));

    private FileStream? TryLock(out bool locked)
    {
        locked = true;
        if (_path is null)
        {
            return null;
        }

        try
        {
            return FileLock.Acquire(_path + ".lock", LockTimeout);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            locked = false;
            LogUnreadable(_logger, ex, _what, _path);
            return null;
        }
    }

    /// <summary>Under the lock: the list as it is now, or false when it can't be known.</summary>
    private bool TryLoad(out UsedList list)
    {
        if (_path is null)
        {
            list = new UsedList(0, _memory);
            return true;
        }

        byte[]? stored;
        try
        {
            stored = Read(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            list = default;
            LogUnreadable(_logger, ex, _what, _path);
            return false;
        }

        if (stored is not null && Parse(stored) is { } parsed)
        {
            list = parsed;
            return true;
        }

        // Unknown which tokens were used (the list is made before the first token is issued, so a missing one was lost):
        // start again, refusing every one issued until now, and keep that, so tokens issued from now on work. If it can't
        // be kept, nothing is accepted.
        list = new UsedList(_time.GetUtcNow().ToUnixTimeSeconds(), new Dictionary<string, long>(StringComparer.Ordinal));
        if (stored is null)
        {
            LogMissing(_logger, _what, _path);
        }
        else
        {
            LogDamaged(_logger, _what, _path);
        }

        return TrySave(list);
    }

    private bool TrySave(UsedList list)
    {
        if (_path is null)
        {
            return true;
        }

        try
        {
            var plain = JsonSerializer.SerializeToUtf8Bytes(new StoredList(FormatVersion, list.NotBefore, list.Used));
            StagedFile.Write(_path, _storage.Protect(plain), _storage.CreateFile, _storage.Secure);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            LogSaveFailed(_logger, ex, _what, _path);
            return false;
        }
    }

    /// <returns>The file's bytes (one more than the most a list can be, when it's longer), or null when there is no file.</returns>
    private static byte[]? Read(string path)
    {
        try
        {
            // Shared for deleting too, so reading never stands in the way of a save replacing the file.
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            var buffer = new byte[Math.Min(stream.Length, MaxStoredLength) + 1];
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

    /// <summary>The list in <paramref name="stored"/>, or null when it can't be decrypted or isn't such a list.</summary>
    private UsedList? Parse(byte[] stored)
    {
        if (stored.Length is 0 or > MaxStoredLength)
        {
            return null;
        }

        try
        {
            var file = JsonSerializer.Deserialize<StoredList>(_storage.Unprotect(stored));
            return file is { Version: FormatVersion, Used: { } used }
                ? new UsedList(file.NotBefore, new Dictionary<string, long>(used, StringComparer.Ordinal))
                : null;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private static void Prune(Dictionary<string, long> entries, long now)
    {
        foreach (var expired in entries.Where(entry => entry.Value < now).Select(entry => entry.Key).ToList())
        {
            entries.Remove(expired);
        }
    }

    private readonly record struct UsedList(long NotBefore, Dictionary<string, long> Used);

    private sealed record StoredList(int Version, long NotBefore, Dictionary<string, long>? Used);

    [LoggerMessage(EventId = 5235, Level = LogLevel.Error, Message = "The list of used {What}s in {Path} can't be opened, so they're all refused until it can. Check its permissions and what else has it open.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string what, string path);

    [LoggerMessage(EventId = 5236, Level = LogLevel.Error, Message = "The list of used {What}s in {Path} can't be decrypted or isn't such a list, so it was started again, refusing all issued until now.")]
    private static partial void LogDamaged(ILogger logger, string what, string path);

    [LoggerMessage(EventId = 5237, Level = LogLevel.Error, Message = "The list of used {What}s couldn't be saved to {Path}, so the one being used was refused.")]
    private static partial void LogSaveFailed(ILogger logger, Exception exception, string what, string path);

    [LoggerMessage(EventId = 5238, Level = LogLevel.Warning, Message = "A {What} was refused because {Max} used ones are remembered already.")]
    private static partial void LogFull(ILogger logger, string what, int max);

    [LoggerMessage(EventId = 5239, Level = LogLevel.Error, Message = "The list of used {What}s in {Path} is missing although tokens were issued, so it was started again, refusing all issued until now.")]
    private static partial void LogMissing(ILogger logger, string what, string path);

    [LoggerMessage(EventId = 5240, Level = LogLevel.Warning, Message = "The list of used {What}s was made in {Path}. There was none: either none were issued before, or it was lost, and then all issued before now are refused.")]
    private static partial void LogCreated(ILogger logger, string what, string path);
}
