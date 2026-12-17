namespace Ship.Broker;

/// <summary>
/// Keeps the outbound connection to the SHIP portal open and executes the requests it receives.
/// The channel, enrollment and directory operations are added in follow-up changes; see docs/architecture.md.
/// </summary>
internal sealed partial class BrokerService(ILogger<BrokerService> logger) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LogNotEnrolled(logger);
        return Task.CompletedTask;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "The broker isn't enrolled with a SHIP portal yet.")]
    private static partial void LogNotEnrolled(ILogger logger);
}