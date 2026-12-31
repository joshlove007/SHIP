using Ship.Broker.Core.Backup;

namespace Ship.Broker;

/// <summary>Scheduled encrypted backups (it does nothing until the Backup settings turn the schedule on).</summary>
internal sealed class BackupService(BackupWorker worker) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => worker.RunAsync(stoppingToken);
}
