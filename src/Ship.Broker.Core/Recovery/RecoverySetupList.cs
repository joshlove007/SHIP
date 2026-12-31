using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Recovery;

/// <summary>What's remembered about one account's recovery set-up.</summary>
/// <param name="Skips">How often it was put off since it was last complete.</param>
/// <param name="ConfirmedAt">When it was last complete for the first time, or confirmed (Unix seconds); 0 when never.</param>
/// <param name="SkippedSession">A hash of the portal session that last put it off.</param>
public sealed record RecoverySetupRecord(int Skips, long ConfirmedAt, string? SkippedSession)
{
    public static RecoverySetupRecord None { get; } = new(0, 0, null);
}

/// <summary>
/// The skips used and the last confirmation per account, in one file next to the used-token lists (in memory without a
/// folder). This backs a reminder, not an access check: a file that can't be read or saved is logged and nobody is
/// stopped from signing in because of it.
/// </summary>
public sealed partial class RecoverySetupList(UsedTokenStorage storage, ILogger<RecoverySetupList> logger)
{
    public const string FileName = "recovery-setup.dat";

    private const int MaxEntries = 100_000;
    private const int MaxStoredLength = 16 * 1024 * 1024;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, RecoverySetupRecord> _memory = new(StringComparer.OrdinalIgnoreCase);
    private readonly string? _path = storage.Folder is { } folder ? Path.Combine(folder, FileName) : null;

    /// <summary>
    /// Changes one account's record in one step and returns the new one, or null when it couldn't be read or saved.
    /// </summary>
    public RecoverySetupRecord? Update(string sid, Func<RecoverySetupRecord, RecoverySetupRecord> change)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        ArgumentNullException.ThrowIfNull(change);
        lock (_gate)
        {
            try
            {
                using var held = _path is null ? null : FileLock.Acquire(_path + ".lock", UsedTokenList.LockTimeout);
                var records = Load();
                var before = records.GetValueOrDefault(sid, RecoverySetupRecord.None);
                var after = change(before);
                if (after == before)
                {
                    return after;
                }

                if (!records.ContainsKey(sid) && records.Count >= MaxEntries)
                {
                    LogFailed(logger, null, _path);
                    return null;
                }

                records[sid] = after;
                if (_path is not null)
                {
                    StagedFile.Write(_path, storage.Protect(JsonSerializer.SerializeToUtf8Bytes(records)), storage.CreateFile, storage.Secure);
                }

                return after;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
            {
                LogFailed(logger, ex, _path);
                return null;
            }
        }
    }

    public static string HashSession(string portalSessionId) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId)));

    private Dictionary<string, RecoverySetupRecord> Load()
    {
        if (_path is null)
        {
            return _memory;
        }

        if (!File.Exists(_path))
        {
            return new(StringComparer.OrdinalIgnoreCase);
        }

        try
        {
            if (new FileInfo(_path).Length <= MaxStoredLength &&
                JsonSerializer.Deserialize<Dictionary<string, RecoverySetupRecord>>(storage.Unprotect(File.ReadAllBytes(_path))) is { } stored)
            {
                return new(stored.Where(entry => entry.Value is not null), StringComparer.OrdinalIgnoreCase);
            }
        }
        catch (Exception ex) when (ex is JsonException or CryptographicException or ArgumentException)
        {
            LogFailed(logger, ex, _path);
        }

        // A damaged list starts again: people get their skips back.
        return new(StringComparer.OrdinalIgnoreCase);
    }

    [LoggerMessage(EventId = 6120, Level = LogLevel.Error, Message = "The recovery set-up list in {Path} can't be read or saved, so skips and yearly checks may not be counted.")]
    private static partial void LogFailed(ILogger logger, Exception? exception, string? path);
}
