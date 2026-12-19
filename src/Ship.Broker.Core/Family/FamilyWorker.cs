using Microsoft.Extensions.Logging;

namespace Ship.Broker.Core.Family;

/// <summary>
/// Runs <see cref="FamilyScheduler"/> every minute (and right after a family change asks it to) for as long as the host runs:
/// the broker service on a DC. Direct LDAP mode doesn't run it (family accounts need the broker). Stops when
/// <see cref="RunAsync"/>'s token is cancelled.
/// </summary>
public sealed partial class FamilyWorker(FamilyScheduler scheduler, FamilySignal signal, TimeProvider timeProvider, ILogger<FamilyWorker> logger)
{
    public static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(1);

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (true)
            {
                try
                {
                    await scheduler.TickAsync(stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    LogFailed(logger, ex);
                }

                using var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                var tick = Task.Delay(CheckInterval, timeProvider, wait.Token);
                var asked = signal.Reader.WaitToReadAsync(wait.Token).AsTask();
                await Task.WhenAny(tick, asked);
                await wait.CancelAsync();
                signal.Reader.TryRead(out _);
                stoppingToken.ThrowIfCancellationRequested();
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Stopping.
        }
    }

    [LoggerMessage(EventId = 7672, Level = LogLevel.Error, Message = "Family accounts: the scheduler's check failed.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
