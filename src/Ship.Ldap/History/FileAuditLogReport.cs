using Microsoft.Extensions.Logging;

namespace Ship.Ldap.History;

/// <summary>
/// What a host says about its activity log when it starts: whether the chain is intact, and the newest hash, which the console
/// and syslog keep where someone who can change the file can't. Also reports events that couldn't be written.
/// </summary>
public static partial class FileAuditLogReport
{
    public static void Start(FileAuditLog log, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(log);
        ArgumentNullException.ThrowIfNull(logger);
        log.WriteFailed = exception => LogWriteFailed(logger, exception.Message);
        AuditLogCheck check;
        try
        {
            check = log.Verify();
        }
        catch (Broker.Core.History.AuditLogException ex)
        {
            LogUnreadable(logger, ex.Message);
            return;
        }

        if (check.Problem is { } problem)
        {
            LogBroken(logger, problem);
        }

        if (check.Last is { } last)
        {
            LogHead(logger, check.First ?? last, last, check.Head!);
        }
    }

    [LoggerMessage(EventId = 7506, Level = LogLevel.Error, Message = "The activity log isn't as SHIP wrote it: {Problem} Someone may have changed it, or a write was cut short.")]
    private static partial void LogBroken(ILogger logger, string problem);

    [LoggerMessage(EventId = 7507, Level = LogLevel.Error, Message = "An event couldn't be written to the activity log: {Reason}")]
    private static partial void LogWriteFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 7508, Level = LogLevel.Information, Message = "The activity log holds records {First} to {Last}; the newest record's hash is {Hash}.")]
    private static partial void LogHead(ILogger logger, long first, long last, string hash);

    [LoggerMessage(EventId = 7509, Level = LogLevel.Error, Message = "The activity log can't be checked: {Reason}")]
    private static partial void LogUnreadable(ILogger logger, string reason);
}
