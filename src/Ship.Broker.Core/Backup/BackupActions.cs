using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Backup;

/// <summary>"Back up now" on the Backup settings.</summary>
public sealed class BackupNowAction(Backups backups) : ISettingsAction
{
    public string Section => BackupPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new("backup-now", "Back up now", "Writes an encrypted backup on the broker's computer, with the saved settings.");

    public async Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        var (file, problem) = await Task.Run(() => backups.Run($"Back up now by {admin.Account.SamAccountName}"), cancellationToken);
        return file is null
            ? new SettingsActionResult(false, $"The backup failed. {problem}")
            : new SettingsActionResult(true, $"Backed up: {BackupText.Describe(file)}");
    }
}

/// <summary>"Show backups": what's in the folder, scheduled ones included.</summary>
public sealed class BackupListAction(Backups backups, BackupWorker worker) : ISettingsAction
{
    private const int Shown = 5;

    public string Section => BackupPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new("backup-list", "Show backups", "The newest backups in the folder.");

    public Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        IReadOnlyList<BackupFile> files;
        try
        {
            files = backups.List();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Task.FromResult(new SettingsActionResult(false, $"The folder can't be read. {ex.Message}"));
        }

        var text = files.Count == 0
            ? $"No backups yet in {backups.Folder}."
            : $"{files.Count} in {backups.Folder}. Newest: {string.Join("; ", files.Take(Shown).Select(BackupText.Describe))}";
        return Task.FromResult(worker.LastProblem is { } problem
            ? new SettingsActionResult(false, $"The last scheduled backup failed. {problem} {text}")
            : new SettingsActionResult(true, text));
    }
}

/// <summary>Says at the top of the section that the scheduled backup is failing.</summary>
public sealed class BackupNotice(BackupWorker worker) : ISettingsNotice
{
    public string Section => BackupPolicy.SectionName;

    public string? Warning => worker.LastProblem is { } problem ? $"The last scheduled backup failed. {problem}" : null;
}

internal static class BackupText
{
    public static string Describe(BackupFile file) => string.Create(
        CultureInfo.InvariantCulture, $"{System.IO.Path.GetFileName(file.Path)} ({Math.Max(1, file.Size / 1024)} KB, {file.Created.UtcDateTime:yyyy-MM-dd HH:mm} UTC)");
}
