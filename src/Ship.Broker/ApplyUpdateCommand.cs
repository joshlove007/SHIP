using Microsoft.Extensions.Logging.EventLog;
using Ship.Broker.Core.Updates;

namespace Ship.Broker;

/// <summary>
/// <c>ship-broker apply-update</c>: the updater. Run by the one-off scheduled task "SHIP Broker update" (as SYSTEM) from the copy
/// in <c>SHIP Broker.updater</c>, never by the service itself. It finishes whatever update.json says is under way, so running it
/// again (after a reboot) is safe, and does nothing without one.
/// </summary>
internal static class ApplyUpdateCommand
{
    public static async Task<int> RunAsync()
    {
        EventLogSource.EnsureRegistered();
        using var loggers = LoggerFactory.Create(builder => builder
            .AddEventLog(new EventLogSettings { SourceName = EventLogSource.Name })
            .AddFilter<EventLogLoggerProvider>("Ship", LogLevel.Information));
        using var downloader = new ReleaseDownloader();
        var applier = new UpdateApplier(
            new WindowsSwapHost(), new ReleaseFetcher(downloader, new ReleaseVerifier()), new UpdateStateFile(WindowsUpdateFolders.StateFile),
            new ConnectedFile(WindowsUpdateFolders.ConnectedFile), TimeProvider.System, loggers.CreateLogger<UpdateApplier>());
        var state = await applier.RunAsync(CancellationToken.None);
        return state is null or { Result: Ship.Channel.BrokerUpdateResult.Updated or Ship.Channel.BrokerUpdateResult.NotChanged } ? 0 : 1;
    }
}

/// <summary>At start, tidies up after a finished update; then runs the daily check (it does nothing until it's turned on).</summary>
internal sealed class UpdateCheckService(BrokerUpdates updates, UpdateCheckWorker worker) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        updates.AtStart();
        return worker.RunAsync(stoppingToken);
    }
}
