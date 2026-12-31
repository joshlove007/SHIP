using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Updates;

/// <summary>
/// The daily check (<see cref="BrokerUpdatePolicy.CheckDaily"/>): fetches the newest release's signed manifest and reports a
/// newer version. It never installs anything; an admin still selects Update now.
/// </summary>
public sealed partial class UpdateCheckWorker(
    ReleaseFetcher fetcher, BrokerUpdates updates, IUpdateInstaller installer, IOptionsMonitor<BrokerUpdatePolicy> policy, TimeProvider timeProvider,
    ILogger<UpdateCheckWorker> logger)
{
    public static readonly TimeSpan Interval = TimeSpan.FromDays(1);
    private static readonly TimeSpan FirstCheck = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan Retry = TimeSpan.FromHours(1);

    private string? _reported;

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        var wait = FirstCheck;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(wait, timeProvider, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            wait = await CheckOnceAsync(stoppingToken) ? Interval : Retry;
        }
    }

    /// <summary>One check. False when GitHub couldn't be asked, so the next one comes sooner.</summary>
    public async Task<bool> CheckOnceAsync(CancellationToken cancellationToken)
    {
        if (!policy.CurrentValue.CheckDaily || !fetcher.CanVerify)
        {
            updates.Available = null;
            return true;
        }

        try
        {
            var check = await fetcher.CheckLatestAsync(installer.RunningVersion, installer.FileName, cancellationToken);
            var found = check.Verified?.Manifest.Version;
            updates.Available = found;
            if (found is not null && found != _reported)
            {
                _reported = found;
                LogAvailable(logger, found, installer.RunningVersion);
            }

            return true;
        }
        catch (ReleaseDownloadException ex)
        {
            LogCheckFailed(logger, ex.Message);
            return false;
        }
    }

    [LoggerMessage(EventId = 3117, Level = LogLevel.Information, Message = "SHIP broker {Version} is available (this broker runs {Running}). An admin can install it from the portal's banner.")]
    private static partial void LogAvailable(ILogger logger, string version, string running);

    [LoggerMessage(EventId = 3119, Level = LogLevel.Warning, Message = "The daily check couldn't ask GitHub for the newest SHIP release: {Reason}. It tries again in an hour.")]
    private static partial void LogCheckFailed(ILogger logger, string reason);
}
