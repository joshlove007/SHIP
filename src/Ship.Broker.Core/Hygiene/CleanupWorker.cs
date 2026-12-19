using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// Runs scheduled stale account cleanup in the background for as long as the host runs (the broker service on a DC): when
/// <see cref="CleanupRuns.IsDue"/> says so, or when an admin presses Run now. Stops when <see cref="RunAsync"/>'s token is
/// cancelled. Direct LDAP mode doesn't run it (scheduled runs need the broker).
/// </summary>
public sealed partial class CleanupWorker(CleanupRuns runs, TimeProvider timeProvider, ILogger<CleanupWorker> logger)
{
    public static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(1);

    private readonly Channel<bool> _runNow = System.Threading.Channels.Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });
    private int _active;

    public bool IsRunning => Volatile.Read(ref _active) > 0;

    /// <summary>Asks for a run as soon as possible; false when no host is running the worker.</summary>
    public bool RequestRun() => IsRunning && _runNow.Writer.TryWrite(true);

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        Interlocked.Increment(ref _active);
        try
        {
            while (true)
            {
                try
                {
                    if (_runNow.Reader.TryRead(out _))
                    {
                        await runs.RunAsync(AdminCleanupTrigger.Settings, stoppingToken);
                    }
                    else if (runs.IsDue(timeProvider.GetUtcNow()))
                    {
                        await runs.RunAsync(AdminCleanupTrigger.Schedule, stoppingToken);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    LogFailed(logger, ex);
                }

                using var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                var tick = Task.Delay(CheckInterval, timeProvider, wait.Token);
                var asked = _runNow.Reader.WaitToReadAsync(wait.Token).AsTask();
                await Task.WhenAny(tick, asked);
                await wait.CancelAsync();
                stoppingToken.ThrowIfCancellationRequested();
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Stopping.
        }
        finally
        {
            Interlocked.Decrement(ref _active);
        }
    }

    [LoggerMessage(EventId = 7645, Level = LogLevel.Error, Message = "Stale account cleanup: checking whether a run is due failed.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
