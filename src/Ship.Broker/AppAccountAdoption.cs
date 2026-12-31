using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core;

namespace Ship.Broker;

/// <summary>
/// At start, records an app accounts OU and group that are there but not recorded (made before the broker recorded them), so
/// their accounts are refused without waiting for the next "Connect an app".
/// </summary>
internal sealed partial class AppAccountAdoption(AppAccountRegistrar registrar, ILogger<AppAccountAdoption> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            var (saved, _, _) = await registrar.RecordAsync(stoppingToken);
            if (!saved)
            {
                LogNotRecorded(logger, null);
            }
        }
#pragma warning disable CA1031 // A directory that isn't ready mustn't stop the broker; the next start tries again.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogNotRecorded(logger, ex);
        }
    }

    [LoggerMessage(EventId = 8061, Level = LogLevel.Warning, Message = "The app accounts OU and group couldn't be recorded at start.")]
    private static partial void LogNotRecorded(ILogger logger, Exception? exception);
}
