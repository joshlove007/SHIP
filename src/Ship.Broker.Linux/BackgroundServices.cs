using Ship.Broker.Core.Backup;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Hygiene;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Observability;
using Ship.Ldap.History;

namespace Ship.Broker.Linux;

/// <summary>Queued security notices and the daily password expiry reminders, for as long as the broker runs.</summary>
internal sealed class NotificationService(NotificationWorker worker) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => worker.RunAsync(stoppingToken);
}

/// <summary>Scheduled stale account cleanup (it only acts when the Cleanup settings turn the schedule on).</summary>
internal sealed class CleanupService(CleanupWorker worker) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => worker.RunAsync(stoppingToken);
}

/// <summary>The family accounts scheduler (it does nothing while family accounts are off).</summary>
internal sealed class FamilyService(FamilyWorker worker) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => worker.RunAsync(stoppingToken);
}

/// <summary>Sends audit events to the syslog server in the background (<c>AuditForwarding</c> in policy.json).</summary>
internal sealed class AuditForwardingService(AuditForwarder forwarder) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => forwarder.RunAsync(stoppingToken);
}

/// <summary>Scheduled encrypted backups (it does nothing until the Backup settings turn the schedule on).</summary>
internal sealed class BackupService(BackupWorker worker) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => worker.RunAsync(stoppingToken);
}

/// <summary>Checks the activity log as the broker starts, and says if it was changed (events 7506 to 7509).</summary>
internal sealed class ActivityLogCheck(FileAuditLog log, ILogger<ActivityLogCheck> logger) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken) => Task.Run(() => FileAuditLogReport.Start(log, logger), cancellationToken);

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
