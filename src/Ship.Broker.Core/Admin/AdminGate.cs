using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The front door of every admin operation: a valid session ticket, a configured admin group, and membership of it
/// (nested groups count). Nothing the portal says about the user's role is trusted.
/// </summary>
public sealed partial class AdminGate(
    SessionResolver sessions, IAdminDirectory directory, IAccountDirectory accounts, IOptionsMonitor<AdminPolicy> policy, TimeProvider timeProvider,
    ILogger<AdminGate> logger)
{
    /// <summary>The admin policy as it is now; changes saved in Settings apply on the next request.</summary>
    public AdminPolicy Policy => policy.CurrentValue;

    public async Task<(AdminAccess Access, ResolvedSession? Session)> CheckAsync(SessionRequest? session, CancellationToken cancellationToken) =>
        await CheckAsync(session, operation: null, cancellationToken);

    /// <summary>
    /// The same, for <paramref name="operation"/>: an admin whose request comes from outside <see cref="AdminPolicy.AllowedNetworks"/>
    /// (as the portal reports the client address) gets <see cref="AdminAccess.OutsideNetwork"/>, recorded as event 7600.
    /// </summary>
    public async Task<(AdminAccess Access, ResolvedSession? Session)> CheckAsync(SessionRequest? session, string? operation, CancellationToken cancellationToken)
    {
        if (await sessions.ResolveSessionAsync(session, cancellationToken) is not { } resolved)
        {
            return (AdminAccess.InvalidSession, null);
        }

        AuditScope.SetClientAddress(AdminNetworks.ParseAddress(session!.ClientAddress)?.ToString());
        var current = Policy;
        if (!current.ConsoleEnabled)
        {
            return (AdminAccess.ConsoleDisabled, resolved);
        }

        if (!await directory.IsMemberOfGroupAsync(resolved.Account, current.Group!.Trim(), cancellationToken))
        {
            return (AdminAccess.NotAdmin, resolved);
        }

        // Checked for admins only, so people who couldn't use the console anyway aren't told about the networks (or logged).
        // A portal without an explicit list of trusted proxies can't vouch for any address, whatever it sends.
        if (current.AllowedNetworks.Count > 0 && session!.NoTrustedProxies)
        {
            LogOutsideNetworks(logger, resolved.Account.SamAccountName, Describe(session.ClientAddress), operation ?? "console",
                "the portal has no explicit Ship__Hosting__TrustedProxyNetworks, so it can't vouch for any address");
            return (AdminAccess.OutsideNetwork, resolved);
        }

        if (!current.AllowsAddress(session!.ClientAddress))
        {
            LogOutsideNetworks(logger, resolved.Account.SamAccountName, Describe(session.ClientAddress), operation ?? "console",
                session.ClientAddress is null ? "the portal couldn't vouch for the address" : "not in Admin:AllowedNetworks");
            return (AdminAccess.OutsideNetwork, resolved);
        }

        return (AdminAccess.Admin, resolved);
    }

    /// <summary>The admin behind the session, or the response refusing the request.</summary>
    public async Task<(AdminSession? Admin, BrokerResponse? Refusal)> EnterAsync(BrokerRequest request, SessionRequest? session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (access, resolved) = await CheckAsync(session, request.Operation, cancellationToken);
        switch (access)
        {
            case AdminAccess.Admin:
                return (new AdminSession(resolved!.Account, resolved.Ticket, AdminNetworks.ParseAddress(session!.ClientAddress)?.ToString(), session.NoTrustedProxies,
                    await AccountIdAsync(resolved.Account, cancellationToken)), null);
            case AdminAccess.OutsideNetwork:
                return (null, BrokerResponse.Fail(request.Id, AdminErrorCodes.OutsideAllowedNetworks,
                    "The directory admin console is only available from your network."));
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

    private const int MaxRememberedIds = 1000;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Guid> _accountIds = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The admin's objectGUID: as the session's account was looked up by its SID with the broker's own rights (a base search on
    /// &lt;SID=...&gt;, so nothing depends on the admin being able to read their own objectSid), or else read as them once and
    /// remembered (it never changes for a SID); null when neither says, so self checks fall back to the SID and treat an
    /// unknown target as the admin's own.
    /// </summary>
    private async Task<Guid?> AccountIdAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        if (account.ObjectGuid is { } resolved && resolved != Guid.Empty)
        {
            return resolved;
        }

        if (_accountIds.TryGetValue(account.Sid, out var known))
        {
            return known;
        }

        try
        {
            if (AdminTarget.Parse(account.Sid) is { } target && await directory.GetUserAsync(account, target, cancellationToken) is { } user &&
                string.Equals(user.Summary.Sid, account.Sid, StringComparison.OrdinalIgnoreCase))
            {
                if (_accountIds.Count < MaxRememberedIds)
                {
                    _accountIds[account.Sid] = user.Summary.Id;
                }

                return user.Summary.Id;
            }

            LogAccountIdUnreadable(logger, null, account.SamAccountName);
        }
#pragma warning disable CA1031 // A failed lookup only means the objectGUID isn't known; self checks then fail closed.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogAccountIdUnreadable(logger, ex, account.SamAccountName);
        }

        return null;
    }

    // Every "recent sign-in" rule goes through here, so Admin:RequireFreshSignIn is the one switch. Off, a session that
    // passed the gate (valid ticket, the right role) is proof enough. The few actions that always ask use the Strict ones.

    /// <summary>Until when the session counts as a recent sign-in; the end of the session when fresh sign-ins aren't asked for; null when it never does (an Entra sign-in without auth_time).</summary>
    public DateTimeOffset? RecentSignInUntil(SessionTicket ticket) => RecentSignInUntil(ticket, Policy.ProtectedActionMaxSignInAge);

    /// <summary>The same, for an action with its own limit.</summary>
    public DateTimeOffset? RecentSignInUntil(SessionTicket ticket, TimeSpan maxAge)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        return Policy.RequireFreshSignIn ? ticket.RecentSignInUntil(maxAge) : ticket.ExpiresAt;
    }

    /// <summary>Whether the session counts as a recent sign-in for an action with its own limit (always, when fresh sign-ins aren't asked for).</summary>
    public bool IsRecentSignIn(SessionTicket ticket, TimeSpan maxAge)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        return !Policy.RequireFreshSignIn || ticket.IsRecentSignIn(maxAge, timeProvider.GetUtcNow());
    }

    public bool HasRecentSignIn(AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return IsRecentSignIn(admin.Ticket, Policy.ProtectedActionMaxSignInAge);
    }

    /// <summary>
    /// The same check, whatever <see cref="AdminPolicy.RequireFreshSignIn"/> says, for the tier-0 actions that always ask: changes
    /// to protected accounts and groups (adminCount=1) to the admin's own account and to accounts in the admin group
    /// (except signing out everywhere, which never asks for the admin's own and doesn't count group membership), adding anyone to the admin group or a group inside it (also by making a group inside it a
    /// security group), every Recycle Bin restore, app accounts ("Connect an app" and changes to them), changes to who SHIP trusts (the Directory
    /// admin, Sign in with Microsoft, Dock, OidcClients, DirectLdap and AuditForwarding settings), the settings that could be used to
    /// take over an account (Mail, MailTemplates, Notifications, PushChannels, Recovery, SecurityQuestions, Authenticator,
    /// Helpdesk, Family, Registration and Profile; see SettingsService.AlwaysAsksFreshSignIn); the portal's directory connection, broker pairing and portal pairing), showing LAPS passwords and BitLocker keys (AdminSecretGate), OIDC client secrets and signing keys, and claiming the admin group at setup.
    /// </summary>
    public bool HasStrictRecentSignIn(AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return admin.Ticket.IsRecentSignIn(Policy.ProtectedActionMaxSignInAge, timeProvider.GetUtcNow());
    }

    /// <summary>
    /// Whether a change to this account has to wait for a fresh sign-in because it's in the admin group, directly or through
    /// other groups: whoever can reset or re-enrol such an account can sign in as an admin. Also for an app account ("Connect an
    /// app"), whose password reads the directory. False with a fresh sign-in, and for anything that isn't an account; true when
    /// the membership can't be read.
    /// </summary>
    public async Task<bool> StaleForAdminAccountAsync(AdminSession admin, AdminObjectKind kind, string? sid, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (kind is not (AdminObjectKind.User or AdminObjectKind.Computer or AdminObjectKind.ServiceAccount) || HasStrictRecentSignIn(admin))
        {
            return false;
        }

        if (sid is null || Policy.Group?.Trim() is not { Length: > 0 } group)
        {
            return true;
        }

        try
        {
            return await accounts.FindBySidAsync(sid, cancellationToken) is { IsAppAccount: true } ||
                await directory.IsSidInGroupAsync(sid, group, cancellationToken) != false;
        }
#pragma warning disable CA1031 // Whatever stops the read, the membership isn't known, so the change waits.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            return true;
        }
    }

    /// <summary>Until when the session counts as a recent sign-in for the tier-0 actions (see <see cref="HasStrictRecentSignIn"/>).</summary>
    public DateTimeOffset? StrictRecentSignInUntil(SessionTicket ticket)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        return ticket.RecentSignInUntil(Policy.ProtectedActionMaxSignInAge);
    }

    [LoggerMessage(EventId = 7003, Level = LogLevel.Warning, Message = "Directory admin console refused {Account} ({Operation}): {Reason}.")]
    private static partial void LogConsoleRefused(ILogger logger, string account, string operation, string reason);

    [LoggerMessage(EventId = 7604, Level = LogLevel.Warning, Message = "Couldn't read the objectGUID of admin {Account}; changes that depend on telling their own account apart are refused where its SID can't be read.")]
    private static partial void LogAccountIdUnreadable(ILogger logger, Exception? exception, string account);

    [LoggerMessage(EventId = 7600, Level = LogLevel.Warning, Message = "Directory admin console refused {Account} from {Address} ({Operation}) under Admin:AllowedNetworks: {Reason}.")]
    private static partial void LogOutsideNetworks(ILogger logger, string account, string address, string operation, string reason);

    // The address for the log: only what parses as an address, never other text the request carried.
    private static string Describe(string? address) => AdminNetworks.ParseAddress(address)?.ToString() ?? "an unknown address";
}
