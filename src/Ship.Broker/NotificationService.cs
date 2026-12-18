using Ship.Broker.Core.Notifications;

namespace Ship.Broker;

/// <summary>Runs the broker's notifications in the background for as long as the service runs: queued security notices and the daily password expiry reminders.</summary>
internal sealed class NotificationService(NotificationWorker worker) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => worker.RunAsync(stoppingToken);
}
