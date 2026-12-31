using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Backup;

/// <summary>What this broker keeps that a rebuilt one needs, and where its backups go by default. Each host has its own.</summary>
public interface IBackupSource
{
    /// <summary>Which broker makes the backup: <c>linux</c> or <c>windows</c>.</summary>
    string Platform { get; }

    string DefaultFolder { get; }

    /// <summary>The files to back up, as they are now.</summary>
    IReadOnlyList<BackupEntry> Collect();

    /// <summary>Makes the folder if it's missing and writes a new file only the broker can read; never over an existing one.</summary>
    void WriteNew(string path, byte[] content);
}

/// <summary>One backup file in the folder.</summary>
public sealed record BackupFile(string Path, long Size, DateTimeOffset Created);

/// <summary>Writes encrypted backups, lists them and deletes the oldest beyond <see cref="BackupPolicy.Keep"/>.</summary>
public sealed partial class Backups(IBackupSource source, IOptionsMonitor<BackupPolicy> policy, TimeProvider time, ILogger<Backups> logger)
{
    private const string NameFormat = "yyyyMMdd-HHmmss";

    private readonly Lock _gate = new();

    /// <summary>Where backups go now, or null when the settings can't be used.</summary>
    public string? Folder => policy.CurrentOrNull() is { } current ? FolderOf(current) : null;

    /// <summary>The backups in the folder, newest first.</summary>
    public IReadOnlyList<BackupFile> List() => Folder is { } folder ? ListIn(LocalFilePath.EnsureLocal(folder)) : [];

    /// <summary>Writes a backup now. Failures are logged, and returned as the reason.</summary>
    public (BackupFile? File, string? Problem) Run(string trigger)
    {
        lock (_gate)
        {
            if (policy.CurrentOrNull() is not { } current)
            {
                return (null, "The Backup settings can't be used. Fix them first.");
            }

            if (string.IsNullOrWhiteSpace(current.PublicKey))
            {
                return (null, "Set a public key and save first.");
            }

            try
            {
                // Checked again right before writing: policy.json can be edited by hand.
                var folder = LocalFilePath.EnsureLocal(FolderOf(current));

                // Only the default folder is made by the broker. Any other was made by someone at the broker's computer, so a
                // setting alone can't have it create folders or write where nobody meant it to.
                if (!string.IsNullOrWhiteSpace(current.Folder) && (!Directory.Exists(folder) || BackupPolicy.IsSystemFolder(BackupPolicy.FollowLinks(folder))))
                {
                    const string Missing = "Make the backup folder on the broker's computer first (system folders aren't allowed).";
                    LogRefusedFolder(logger, folder, trigger);
                    return (null, Missing);
                }

                var now = time.GetUtcNow();
                var content = BackupArchive.Write(current.PublicKey, source.Platform, Environment.MachineName, now, source.Collect());
                var path = Path.Combine(folder, $"ship-backup-{now.UtcDateTime.ToString(NameFormat, CultureInfo.InvariantCulture)}Z.shipbak");
                source.WriteNew(path, content);
                var fingerprint = BackupArchive.Fingerprint(current.PublicKey);
                LogWritten(logger, path, content.Length, fingerprint, trigger);
                Prune(folder, current.Keep);
                return (new BackupFile(path, content.Length, now), null);
            }
#pragma warning disable CA1031 // A backup that fails for any reason has to say so, not take the scheduler down.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogFailed(logger, ex, trigger);
                return (null, ex.Message);
            }
        }
    }

    private string FolderOf(BackupPolicy current) =>
        string.IsNullOrWhiteSpace(current.Folder) ? source.DefaultFolder : current.Folder.Trim();

    private static List<BackupFile> ListIn(string folder)
    {
        var files = new List<BackupFile>();
        if (!Directory.Exists(folder))
        {
            return files;
        }

        foreach (var file in new DirectoryInfo(folder).EnumerateFiles("ship-backup-*.shipbak"))
        {
            // Only names SHIP writes are listed or ever deleted.
            if (Name().Match(file.Name) is { Success: true } match &&
                DateTimeOffset.TryParseExact(match.Groups[1].Value, NameFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var created))
            {
                files.Add(new BackupFile(file.FullName, file.Length, created));
            }
        }

        return [.. files.OrderByDescending(file => file.Created)];
    }

    private void Prune(string folder, int keep)
    {
        foreach (var old in ListIn(folder).Skip(keep))
        {
            try
            {
                File.Delete(old.Path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                LogNotDeleted(logger, ex, old.Path);
            }
        }
    }

    [GeneratedRegex(@"^ship-backup-(\d{8}-\d{6})Z\.shipbak$")]
    private static partial Regex Name();

    [LoggerMessage(EventId = 7900, Level = LogLevel.Information, Message = "Backup written ({Trigger}): {File}, {Bytes} bytes, for the key with fingerprint {Fingerprint}.")]
    private static partial void LogWritten(ILogger logger, string file, long bytes, string fingerprint, string trigger);

    [LoggerMessage(EventId = 7901, Level = LogLevel.Error, Message = "The backup ({Trigger}) failed.")]
    private static partial void LogFailed(ILogger logger, Exception exception, string trigger);

    [LoggerMessage(EventId = 7902, Level = LogLevel.Warning, Message = "An old backup couldn't be deleted: {File}.")]
    private static partial void LogNotDeleted(ILogger logger, Exception exception, string file);

    [LoggerMessage(EventId = 7904, Level = LogLevel.Error, Message = "The backup ({Trigger}) wasn't written: {Folder} doesn't exist or is a system folder.")]
    private static partial void LogRefusedFolder(ILogger logger, string folder, string trigger);
}
