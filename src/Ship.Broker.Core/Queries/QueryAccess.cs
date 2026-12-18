using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// The front door of every query and bulk operation: the admin console's own check (<see cref="AdminGate"/>), the directory
/// connection offering objects at all (not in direct LDAP mode), and the <see cref="QueriesPolicy"/>. A Queries section the
/// broker can't use refuses every query request (event 2006) on purpose: what an admin may run and change depends on it.
/// </summary>
internal sealed partial class QueryAccess(AdminGate gate, AdminObjects objects, IOptionsMonitor<QueriesPolicy> policy, ILogger<QueryAccess> logger)
{
    public enum Need
    {
        /// <summary>Running, listing and saving queries.</summary>
        Queries,

        /// <summary>Previewing or applying a bulk action: bulk actions allowed and a recent sign-in.</summary>
        Bulk,

        /// <summary>Stopping a bulk plan, which only ever changes less.</summary>
        StopBulk,
    }

    public AdminGate Gate => gate;

    public async Task<(AdminSession? Admin, QueriesPolicy? Policy, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, Need need, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, null, refusal);
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return (admin, null, unavailable);
        }

        var current = policy.CurrentValue;
        if (!current.Enabled)
        {
            return (admin, null, RefuseQuery(request, admin, AdminQueryErrorCodes.QueriesDisabled, "Queries are turned off in the broker policy.", "queries are turned off"));
        }

        if (need == Need.Bulk && !current.AllowBulkActions)
        {
            return (admin, null, RefuseBulk(request, admin, AdminQueryErrorCodes.BulkDisabled, "Bulk actions are turned off in the broker policy.", "bulk actions are turned off"));
        }

        if (need == Need.Bulk && !gate.HasRecentSignIn(admin))
        {
            return (admin, null, RefuseBulk(request, admin, AdminErrorCodes.ReauthenticationRequired, "Bulk actions need a recent sign-in. Sign in again to continue.",
                admin.Ticket.SignedInAt is { } signedIn
                    ? $"signed in {signedIn:u}, longer ago than the policy allows"
                    : "the session's sign-in time is unknown (Entra didn't send auth_time), so it doesn't count as recent"));
        }

        return (admin, current, null);
    }

    /// <summary>Refuses a query request, logged as event 7352.</summary>
    public BrokerResponse RefuseQuery(BrokerRequest request, AdminSession admin, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogQueryRefused(logger, admin.Account.SamAccountName, request.Operation, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    /// <summary>Refuses a bulk request as a whole, logged as event 7365.</summary>
    public BrokerResponse RefuseBulk(BrokerRequest request, AdminSession admin, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogBulkRefused(logger, admin.Account.SamAccountName, request.Operation, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    /// <summary>The answer when saved queries can't be read or written, logged as event 7355.</summary>
    public BrokerResponse StoreFailed(BrokerRequest request, AdminSession admin, SavedQueryStoreException exception)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogStoreFailed(logger, exception, admin.Account.SamAccountName, request.Operation);
        return BrokerResponse.Fail(request.Id, AdminQueryErrorCodes.StoreUnavailable,
            "Saved queries can't be read or saved on the domain controller right now. The broker's event log has the details.");
    }

    [LoggerMessage(EventId = 7352, Level = LogLevel.Warning, Message = "Query refused for {Admin} ({Operation}): {Reason}.")]
    private static partial void LogQueryRefused(ILogger logger, string admin, string operation, string reason);

    [LoggerMessage(EventId = 7355, Level = LogLevel.Error, Message = "Saved queries couldn't be read or written for {Admin} ({Operation}); nothing was saved over them.")]
    private static partial void LogStoreFailed(ILogger logger, Exception exception, string admin, string operation);

    [LoggerMessage(EventId = 7365, Level = LogLevel.Warning, Message = "Bulk action refused for {Admin} ({Operation}): {Reason}.")]
    private static partial void LogBulkRefused(ILogger logger, string admin, string operation, string reason);
}
