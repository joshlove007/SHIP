using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.History;

/// <summary>
/// The front door of attribute history and the activity log: the admin console's own check (<see cref="AdminGate"/>), the
/// <see cref="HistoryPolicy"/>, and something to read (replication metadata needs the broker acting as the admin; the activity
/// log needs an event log). Neither needs a recent sign-in: they only show what happened. A History section the broker can't
/// use refuses every request here (event 2006) on purpose; nothing else depends on it.
/// </summary>
public sealed partial class HistoryAccess(
    AdminGate gate, AdminObjects objects, IAuditLogReader log, IOptionsMonitor<HistoryPolicy> policy, ILogger<HistoryAccess> logger)
{
    public const string HistoryUnavailableMessage =
        "Attribute history comes from Active Directory's replication metadata, which SHIP reads through its broker on a domain controller, as you. It isn't available in direct LDAP mode.";

    public const string ActivityUnavailableMessage =
        "SHIP's activity log is the broker's event log on the domain controller. In direct LDAP mode there's no broker, and the portal keeps no log of its own to browse here: its events go to the container's log.";

    public enum Need
    {
        AttributeHistory,
        Activity,
    }

    public AdminObjects Objects => objects;

    public IAuditLogReader Log => log;

    public async Task<(AdminSession? Admin, HistoryPolicy? Policy, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, Need need, string action, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, null, refusal);
        }

        var current = policy.CurrentValue;
        var refused = need switch
        {
            Need.AttributeHistory when !current.AttributeHistory =>
                Refuse(request, admin, action, AdminHistoryErrorCodes.HistoryDisabled, "Attribute history is turned off in the broker policy.", "attribute history is turned off"),
            Need.AttributeHistory when !objects.IsAvailable =>
                Refuse(request, admin, action, AdminHistoryErrorCodes.HistoryUnavailable, HistoryUnavailableMessage,
                    "replication metadata can't be read with this directory connection (direct LDAP mode)"),
            Need.Activity when !current.Activity =>
                Refuse(request, admin, action, AdminHistoryErrorCodes.ActivityDisabled, "The activity log is turned off in the broker policy.", "the activity log is turned off"),
            Need.Activity when !log.IsAvailable =>
                Refuse(request, admin, action, AdminHistoryErrorCodes.ActivityUnavailable, ActivityUnavailableMessage, "there is no event log to read here (direct LDAP mode)"),
            _ => null,
        };
        return refused is null ? (admin, current, null) : (admin, null, refused);
    }

    /// <summary>Refuses a request, logged as event 7503.</summary>
    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, action, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    public void ActivityShown(AdminSession admin, string filters, int count, bool export)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (export)
        {
            LogActivityExported(logger, admin.Account.SamAccountName, filters, count);
        }
        else
        {
            LogActivityShown(logger, admin.Account.SamAccountName, filters, count);
        }
    }

    public void HistoryShown(AdminSession admin, AdminObjectState target, int unreadable)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(target);
        if (unreadable > 0)
        {
            LogUnreadable(logger, admin.Account.SamAccountName, unreadable, target.Label);
        }

        LogHistoryShown(logger, admin.Account.SamAccountName, target.Label);
    }

    public void LogFailed(AdminSession admin, string action, Exception exception)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogUnreadableLog(logger, exception, admin.Account.SamAccountName, action);
    }

    [LoggerMessage(EventId = 7500, Level = LogLevel.Information, Message = "Admin {Admin} looked at SHIP activity ({Filters}): {Count} shown.")]
    private static partial void LogActivityShown(ILogger logger, string admin, string filters, int count);

    [LoggerMessage(EventId = 7501, Level = LogLevel.Information, Message = "Admin {Admin} exported SHIP activity as CSV ({Filters}): {Count} events.")]
    private static partial void LogActivityExported(ILogger logger, string admin, string filters, int count);

    [LoggerMessage(EventId = 7502, Level = LogLevel.Information, Message = "Admin {Admin} looked at the attribute history of {Target}.")]
    private static partial void LogHistoryShown(ILogger logger, string admin, string target);

    [LoggerMessage(EventId = 7503, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string reason);

    [LoggerMessage(EventId = 7504, Level = LogLevel.Error, Message = "The broker couldn't read its own event log for admin {Admin} ({Action}).")]
    private static partial void LogUnreadableLog(ILogger logger, Exception exception, string admin, string action);

    [LoggerMessage(EventId = 7505, Level = LogLevel.Warning, Message = "Admin {Admin}: {Count} replication metadata values of {Target} weren't in the format Active Directory writes, so they were left out.")]
    private static partial void LogUnreadable(ILogger logger, string admin, int count, string target);
}
