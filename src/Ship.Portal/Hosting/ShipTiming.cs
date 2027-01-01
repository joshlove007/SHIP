namespace Ship.Portal.Hosting;

/// <summary>
/// Timings for measuring how quickly framed pages and broker calls answer, off unless the log level of
/// <see cref="Category"/> is set to Debug (for example <c>Logging__LogLevel__Ship.Portal.Timing=Debug</c>). They name only
/// fixed things (a surface, "page", a broker operation, an outcome) and never a person, an address or a subject.
/// </summary>
internal static partial class ShipTiming
{
    public const string Category = "Ship.Portal.Timing";

    [LoggerMessage(EventId = 3900, Level = LogLevel.Debug, Message = "Framed {Page} started its answer after {Milliseconds} ms (waited {HostsWaitMilliseconds} ms for the paired portals, signed in: {SignedIn}).")]
    public static partial void FramedAnswer(ILogger logger, string page, long milliseconds, long hostsWaitMilliseconds, bool signedIn);

    [LoggerMessage(EventId = 3901, Level = LogLevel.Debug, Message = "Broker call {Operation} took {Milliseconds} ms ({Outcome}).")]
    public static partial void BrokerCall(ILogger logger, string operation, long milliseconds, string outcome);
}
