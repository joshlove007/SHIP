using Ship.Broker.Core.Hygiene;

namespace Ship.Broker;

/// <summary>Runs scheduled stale account cleanup in the background for as long as the service runs (it only acts when the Cleanup settings turn the schedule on).</summary>
internal sealed class CleanupService(CleanupWorker worker) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => worker.RunAsync(stoppingToken);
}
