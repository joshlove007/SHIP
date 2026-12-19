using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Ship.Broker.Core.SecureAccount;

/// <summary>
/// Remembers which "Wasn't me" links were used, until they would have expired anyway, so each works once. Kept in a small
/// file when the host gives one (<see cref="SecureLinkStorage"/>), replaced in one step on every use. A file that can't be
/// read is never taken as "nothing used": links issued before that moment are refused instead.
/// </summary>
public sealed partial class SecureLinkUses(SecureLinkStorage storage, TimeProvider timeProvider, ILogger<SecureLinkUses> logger)
{
    /// <summary>The most used links remembered at once. Past it new uses are refused (links are only issued with mail, which is limited).</summary>
    public const int MaxEntries = 10_000;

    private const long MaxFileBytes = 2 * 1024 * 1024;

    private readonly Lock _gate = new();
    private Dictionary<string, long>? _used;
    private long _notBefore;

    /// <summary>
    /// Marks the link <paramref name="id"/> used, atomically. False when it was used before, was issued before the list
    /// could last be read, or the list is full.
    /// </summary>
    public bool TryUse(string id, DateTimeOffset issuedAt, DateTimeOffset expiresAt)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        lock (_gate)
        {
            var used = Load();
            var now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
            // Whole seconds on both sides: a link issued in the same second as the cutoff may be one that was used, so it's refused too.
            if (issuedAt.ToUnixTimeSeconds() <= _notBefore || used.ContainsKey(id))
            {
                return false;
            }

            foreach (var key in used.Where(entry => entry.Value < now).Select(entry => entry.Key).ToList())
            {
                used.Remove(key);
            }

            if (used.Count >= MaxEntries)
            {
                LogFull(logger, MaxEntries);
                return false;
            }

            used[id] = expiresAt.ToUnixTimeSeconds();
            Save(used);
            return true;
        }
    }

    private Dictionary<string, long> Load()
    {
        if (_used is not null)
        {
            return _used;
        }

        _used = new Dictionary<string, long>(StringComparer.Ordinal);
        if (storage.UsedLinksPath is not { } path)
        {
            return _used;
        }

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > MaxFileBytes)
            {
                throw new InvalidDataException("The file is larger than any list SHIP writes.");
            }

            var file = JsonSerializer.Deserialize<UsedFile>(stream) ?? throw new InvalidDataException("The file is empty.");
            _notBefore = file.NotBefore;
            foreach (var (key, expires) in file.Used ?? [])
            {
                _used[key] = expires;
            }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            // Nothing used yet.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            // Unknown which links were used: refuse every link issued until now rather than let one work twice.
            _notBefore = timeProvider.GetUtcNow().ToUnixTimeSeconds();
            LogUnreadable(logger, ex, path);
        }

        return _used;
    }

    private void Save(Dictionary<string, long> used)
    {
        if (storage.UsedLinksPath is not { } path)
        {
            return;
        }

        try
        {
            StagedFile.Write(path, JsonSerializer.SerializeToUtf8Bytes(new UsedFile(_notBefore, used)), secure: storage.Secure);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The link still works now (it only signs sessions out); after a restart it could work once more.
            LogSaveFailed(logger, ex, path);
        }
    }

    private sealed record UsedFile(long NotBefore, Dictionary<string, long>? Used);

    [LoggerMessage(EventId = 5203, Level = LogLevel.Error, Message = "The list of used \"Wasn't me\" links couldn't be saved to {Path}. The link worked; after a broker restart it could work once more.")]
    private static partial void LogSaveFailed(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 5204, Level = LogLevel.Warning, Message = "The list of used \"Wasn't me\" links in {Path} couldn't be read, so every link sent until now is refused.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 5205, Level = LogLevel.Warning, Message = "A \"Wasn't me\" link was refused because {Max} used links are remembered already.")]
    private static partial void LogFull(ILogger logger, int max);
}
