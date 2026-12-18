using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The front door of every admin operation: a valid session ticket, a configured admin group, and membership of it
/// (nested groups count). Nothing the portal says about the user's role is trusted.
/// </summary>
public sealed partial class AdminGate(
    SessionResolver sessions, IAdminDirectory directory, IOptionsMonitor<AdminPolicy> policy, TimeProvider timeProvider, ILogger<AdminGate> logger)
{
    /// <summary>The admin policy as it is now; changes saved in Settings apply on the next request.</summary>
    public AdminPolicy Policy => policy.CurrentValue;

    public async Task<(AdminAccess Access, ResolvedSession? Session)> CheckAsync(SessionRequest? session, CancellationToken cancellationToken)
    {
        if (await sessions.ResolveSessionAsync(session, cancellationToken) is not { } resolved)
        {
            return (AdminAccess.InvalidSession, null);
        }

        var current = Policy;
        if (!current.ConsoleEnabled)
        {
            return (AdminAccess.ConsoleDisabled, resolved);
        }

        return await directory.IsMemberOfGroupAsync(resolved.Account, current.Group!.Trim(), cancellationToken)
            ? (AdminAccess.Admin, resolved)
            : (AdminAccess.NotAdmin, resolved);
    }

    /// <summary>The admin behind the session, or the response refusing the request.</summary>
    public async Task<(AdminSession? Admin, BrokerResponse? Refusal)> EnterAsync(BrokerRequest request, SessionRequest? session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (access, resolved) = await CheckAsync(session, cancellationToken);
        switch (access)
        {
            case AdminAccess.Admin:
                return (new AdminSession(resolved!.Account, resolved.Ticket), null);
            case AdminAccess.ConsoleDisabled:
                LogConsoleRefused(logger, resolved!.Account.SamAccountName, request.Operation, "the console is turned off (no admin group in the broker policy)");
                return (null, BrokerResponse.Fail(request.Id, AdminErrorCodes.ConsoleDisabled,
                    "The directory admin console is turned off. An administrator can turn it on in the broker's policy."));
            case AdminAccess.NotAdmin:
                LogConsoleRefused(logger, resolved!.Account.SamAccountName, request.Operation, "not a member of the admin group");
                return (null, BrokerResponse.Fail(request.Id, AdminErrorCodes.NotAdmin, "Your account isn't allowed to use the directory admin console."));
            default:
                return (null, SessionResolver.InvalidSession(request));
        }
    }

    /// <summary>Until when the session counts as a recent sign-in; null when it never does (an Entra sign-in without auth_time).</summary>
    public DateTimeOffset? RecentSignInUntil(SessionTicket ticket)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        return ticket.RecentSignInUntil(Policy.ProtectedActionMaxSignInAge);
    }

    public bool HasRecentSignIn(AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return admin.Ticket.IsRecentSignIn(Policy.ProtectedActionMaxSignInAge, timeProvider.GetUtcNow());
    }

    [LoggerMessage(EventId = 7003, Level = LogLevel.Warning, Message = "Directory admin console refused {Account} ({Operation}): {Reason}.")]
    private static partial void LogConsoleRefused(ILogger logger, string account, string operation, string reason);
}
