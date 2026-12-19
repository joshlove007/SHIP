using Ship.Broker.Core.Family;

namespace Ship.Broker;

/// <summary>Runs the family accounts scheduler in the background for as long as the service runs (it does nothing while family accounts are off).</summary>
internal sealed class FamilyService(FamilyWorker worker) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => worker.RunAsync(stoppingToken);
}
