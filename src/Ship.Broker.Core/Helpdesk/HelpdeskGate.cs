using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The front door of every helpdesk operation: a valid session ticket, the helpdesk turned on (and allowed in direct LDAP
/// mode, where it is), membership of a helpdesk group (nested groups count), and a request from inside
/// <c>Admin:AllowedNetworks</c>, as for the admin console. Nothing the portal says about the user's role is trusted.
/// </summary>
public sealed partial class HelpdeskGate(
    SessionResolver sessions,
    IAdminDirectory directory,
    IHelpdeskDirectory helpdeskDirectory,
    IOptionsMonitor<HelpdeskPolicy> policy,
    IOptionsMonitor<AdminPolicy> adminPolicy,
    TimeProvider timeProvider,
    ILogger<HelpdeskGate> logger)
{
    /// <summary>The helpdesk policy as it is now; changes saved in Settings apply on the next request.</summary>
    public HelpdeskPolicy Policy => policy.CurrentValue;

    public Task<(HelpdeskAccess Access, ResolvedSession? Session)> CheckAsync(SessionRequest? session, CancellationToken cancellationToken) =>
        CheckAsync(session, operation: null, cancellationToken);

    /// <summary>
    /// The same, for <paramref name="operation"/>: a helpdesk user whose request comes from outside <c>Admin:AllowedNetworks</c>
    /// (as the portal reports the client address) gets <see cref="HelpdeskAccess.OutsideNetwork"/>, recorded as event 7600.
    /// </summary>
    public async Task<(HelpdeskAccess Access, ResolvedSession? Session)> CheckAsync(SessionRequest? session, string? operation, CancellationToken cancellationToken)
    {
        if (await sessions.ResolveSessionAsync(session, cancellationToken) is not { } resolved)
        {
            return (HelpdeskAccess.InvalidSession, null);
        }

        AuditScope.SetClientAddress(AdminNetworks.ParseAddress(session!.ClientAddress)?.ToString());
        var access = await AccessAsync(resolved.Account, Policy, cancellationToken);
        // Checked for helpdesk users only, as the console checks admins only. A set-password link isn't a session and never
        // comes here: the person it was sent to uses it from wherever they are.
        if (access == HelpdeskAccess.Helpdesk && !AllowsNetwork(resolved.Account, session!, operation ?? "helpdesk"))
        {
            return (HelpdeskAccess.OutsideNetwork, resolved);
        }

        return (access, resolved);
    }

    /// <summary>
    /// Whether the request comes from inside <c>Admin:AllowedNetworks</c>, by the same rules as the admin console. The Admin
    /// section is read leniently, but fails closed: while it can't be used, the networks can't be told, so none is allowed.
    /// </summary>
    private bool AllowsNetwork(DirectoryAccount account, SessionRequest session, string operation)
    {
        if (adminPolicy.CurrentOrNull() is not { } admin)
        {
            LogOutsideNetworks(logger, account.SamAccountName, Describe(session.ClientAddress), operation,
                "the Admin section can't be used, so the allowed networks can't be told");
            return false;
        }

        // A portal without an explicit list of trusted proxies can't vouch for any address, whatever it sends.
        if (admin.AllowedNetworks.Count > 0 && session.NoTrustedProxies)
        {
            LogOutsideNetworks(logger, account.SamAccountName, Describe(session.ClientAddress), operation,
                "the portal has no explicit Ship__Hosting__TrustedProxyNetworks, so it can't vouch for any address");
            return false;
        }

        if (!admin.AllowsAddress(session.ClientAddress))
        {
            LogOutsideNetworks(logger, account.SamAccountName, Describe(session.ClientAddress), operation,
                session.ClientAddress is null ? "the portal couldn't vouch for the address" : "not in Admin:AllowedNetworks");
            return false;
        }

        return true;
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
        var (access, resolved) = await CheckAsync(session, request.Operation, cancellationToken);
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
            case HelpdeskAccess.OutsideNetwork:
                return (null, BrokerResponse.Fail(request.Id, AdminErrorCodes.OutsideAllowedNetworks, "The helpdesk is only available from your network."));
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
        return adminPolicy.CurrentValue.RequireFreshSignIn ? ticket.RecentSignInUntil(Policy.MaxSignInAge) : ticket.ExpiresAt;
    }

    public bool HasRecentSignIn(HelpdeskSession helpdesk, HelpdeskPolicy current)
    {
        ArgumentNullException.ThrowIfNull(helpdesk);
        ArgumentNullException.ThrowIfNull(current);
        return !adminPolicy.CurrentValue.RequireFreshSignIn || helpdesk.Ticket.IsRecentSignIn(current.MaxSignInAge, timeProvider.GetUtcNow());
    }

    [LoggerMessage(EventId = 7600, Level = LogLevel.Warning, Message = "Helpdesk refused {Account} from {Address} ({Operation}) under Admin:AllowedNetworks: {Reason}.")]
    private static partial void LogOutsideNetworks(ILogger logger, string account, string address, string operation, string reason);

    // The address for the log: only what parses as an address, never other text the request carried.
    private static string Describe(string? address) => AdminNetworks.ParseAddress(address)?.ToString() ?? "an unknown address";

    [LoggerMessage(EventId = 7562, Level = LogLevel.Warning, Message = "Helpdesk refused {Account} ({Operation}): {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string operation, string reason);
}
