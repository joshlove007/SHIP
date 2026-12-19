using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The front door of every helpdesk operation: a valid session ticket, the helpdesk turned on (and allowed in direct LDAP
/// mode, where it is), and membership of a helpdesk group (nested groups count). Nothing the portal says about the user's
/// role is trusted.
/// </summary>
public sealed partial class HelpdeskGate(
    SessionResolver sessions,
    IAdminDirectory directory,
    IHelpdeskDirectory helpdeskDirectory,
    IOptionsMonitor<HelpdeskPolicy> policy,
    TimeProvider timeProvider,
    ILogger<HelpdeskGate> logger)
{
    /// <summary>The helpdesk policy as it is now; changes saved in Settings apply on the next request.</summary>
    public HelpdeskPolicy Policy => policy.CurrentValue;

    public async Task<(HelpdeskAccess Access, ResolvedSession? Session)> CheckAsync(SessionRequest? session, CancellationToken cancellationToken)
    {
        if (await sessions.ResolveSessionAsync(session, cancellationToken) is not { } resolved)
        {
            return (HelpdeskAccess.InvalidSession, null);
        }

        return (await AccessAsync(resolved.Account, Policy, cancellationToken), resolved);
    }

    /// <summary>Whether <paramref name="account"/> may use the helpdesk under <paramref name="current"/>, checked again for every request and every link.</summary>
    public async Task<HelpdeskAccess> AccessAsync(DirectoryAccount account, HelpdeskPolicy current, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(current);
        if (!current.Enabled)
        {
            return HelpdeskAccess.Disabled;
        }

        if (!helpdeskDirectory.ActsAsUser && !current.AllowDirectLdap)
        {
            return HelpdeskAccess.DirectLdapRefused;
        }

        // A group that can't be found counts as one the account isn't in.
        foreach (var group in current.GroupNames)
        {
            if (await directory.IsMemberOfGroupAsync(account, group, cancellationToken))
            {
                return HelpdeskAccess.Helpdesk;
            }
        }

        return HelpdeskAccess.NotHelpdesk;
    }

    /// <summary>The helpdesk user behind the session, or the response refusing the request.</summary>
    public async Task<(HelpdeskSession? Helpdesk, BrokerResponse? Refusal)> EnterAsync(BrokerRequest request, SessionRequest? session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (access, resolved) = await CheckAsync(session, cancellationToken);
        switch (access)
        {
            case HelpdeskAccess.Helpdesk:
                return (new HelpdeskSession(resolved!.Account, resolved.Ticket), null);
            case HelpdeskAccess.Disabled:
                LogRefused(logger, resolved!.Account.SamAccountName, request.Operation, "the helpdesk is turned off");
                return (null, BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.Disabled, "The helpdesk is turned off. An administrator can turn it on in Settings."));
            case HelpdeskAccess.DirectLdapRefused:
                LogRefused(logger, resolved!.Account.SamAccountName, request.Operation, "direct LDAP mode, and Helpdesk:AllowDirectLdap is off");
                return (null, BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.Disabled,
                    "The helpdesk needs the SHIP broker on a domain controller. An administrator can allow it in direct LDAP mode in Settings."));
            case HelpdeskAccess.NotHelpdesk:
                LogRefused(logger, resolved!.Account.SamAccountName, request.Operation, "not a member of a helpdesk group");
                return (null, BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.NotHelpdesk, "Your account isn't allowed to use the helpdesk."));
            default:
                return (null, SessionResolver.InvalidSession(request));
        }
    }

    /// <summary>Until when the session counts as a recent sign-in; null when it never does (an Entra sign-in without auth_time).</summary>
    public DateTimeOffset? RecentSignInUntil(SessionTicket ticket)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        return ticket.RecentSignInUntil(Policy.MaxSignInAge);
    }

    public bool HasRecentSignIn(HelpdeskSession helpdesk, HelpdeskPolicy current)
    {
        ArgumentNullException.ThrowIfNull(helpdesk);
        ArgumentNullException.ThrowIfNull(current);
        return helpdesk.Ticket.IsRecentSignIn(current.MaxSignInAge, timeProvider.GetUtcNow());
    }

    [LoggerMessage(EventId = 7562, Level = LogLevel.Warning, Message = "Helpdesk refused {Account} ({Operation}): {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string operation, string reason);
}
