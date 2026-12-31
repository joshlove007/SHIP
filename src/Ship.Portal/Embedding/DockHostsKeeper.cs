using Microsoft.Extensions.Hosting;

namespace Ship.Portal.Embedding;

/// <summary>
/// Keeps <see cref="DockHosts"/> read ahead of its <see cref="DockHosts.Fresh"/> bound while nothing asks for it, so the
/// first framed page after a quiet spell doesn't wait for the broker. One check every few seconds; a read only when due.
/// </summary>
internal sealed class DockHostsKeeper(DockHosts hosts, TimeProvider time) : BackgroundService
{
    internal static readonly TimeSpan Every = TimeSpan.FromSeconds(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Every, time);
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            hosts.KeepFresh();
        }
    }
}
