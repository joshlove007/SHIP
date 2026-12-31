using System.Globalization;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Backup;

/// <summary>Scheduled backups. When one is due is read from the files themselves, so a restart neither skips nor repeats one.</summary>
public sealed class BackupWorker(Backups backups, IOptionsMonitor<BackupPolicy> policy, TimeProvider time)
{
    private static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan RetryAfter = TimeSpan.FromHours(1);

    private DateTimeOffset _failed = DateTimeOffset.MinValue;

    /// <summary>Why the last scheduled backup failed, until one works.</summary>
    public string? LastProblem { get; private set; }

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (true)
            {
                Check();
                await Task.Delay(CheckInterval, time, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Stopping.
        }
    }

    /// <summary>Makes a backup when one is due.</summary>
    internal void Check()
    {
        if (time.GetUtcNow() - _failed < RetryAfter || !IsDue())
        {
            return;
        }

        var (_, problem) = backups.Run("schedule");
        LastProblem = problem;
        _failed = problem is null ? DateTimeOffset.MinValue : time.GetUtcNow();
    }

    private bool IsDue()
    {
        if (policy.CurrentOrNull() is not { ScheduleEnabled: true } current ||
            !TimeOnly.TryParseExact(current.RunTime, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var at))
        {
            // Nothing is scheduled any more, so an old failure isn't news.
            LastProblem = null;
            return false;
        }

        // The latest time of day that has passed, in this computer's time zone.
        var now = time.GetLocalNow();
        var slot = now.Date + at.ToTimeSpan();
        if (slot > now.DateTime)
        {
            slot = slot.AddDays(-1);
        }

        try
        {
            var files = backups.List();
            return files.Count == 0 || TimeZoneInfo.ConvertTime(files[0].Created, time.LocalTimeZone).DateTime < slot.AddDays(1 - current.EveryDays);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LastProblem = ex.Message;
            return false;
        }
    }
}
