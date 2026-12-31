using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// The front door of every family request. Admin requests (<c>AsAdmin</c>) pass the console's own gate (the admin group and
/// <c>Admin:AllowedNetworks</c>); parent requests need a valid session, family accounts on with
/// <see cref="FamilyPolicy.ParentsCanManage"/>, and a parent who isn't inside the kids' OUs. Then each kid is read again and
/// checked: a parent only ever reaches kids who name them as a parent, inside the kids' OUs, and nobody reaches protected,
/// admin or helpdesk accounts this way. Nothing the portal says about anyone's role is trusted.
/// </summary>
public sealed partial class FamilyGate(
    SessionResolver sessions, AdminGate adminGate, FamilyKids kids, IOptionsMonitor<FamilyPolicy> policy, TimeProvider timeProvider, ILogger<FamilyGate> logger)
{
    public const string NotFoundMessage = "That account doesn't exist, or it isn't one of your kids.";

    public const string ProtectedMessage = "SHIP can't change this account through family accounts: it's protected, an admin's, or outside the kids' OUs.";

    public const string ProtectedForParentsMessage = "This account can't be changed from My family. Ask an administrator.";

    /// <summary>The family policy as it is now. Throws when the section breaks its rules, so every family request is refused (event 2006).</summary>
    public FamilyPolicy Policy => policy.CurrentValue;

    /// <summary>The family policy, or null when the section can't be used: for what must keep working without it (Home).</summary>
    public FamilyPolicy? PolicyOrNull => policy.CurrentOrNull();

    public TimeProvider Time => timeProvider;

    public AdminGate AdminGate => adminGate;

    /// <summary>The time zone schedules use; null when the setting names one this machine doesn't know.</summary>
    public TimeZoneInfo? Zone(FamilyPolicy current)
    {
        ArgumentNullException.ThrowIfNull(current);
        return current.Zone(timeProvider.LocalTimeZone);
    }

    /// <summary>The parent or admin behind the session, or the response refusing the request.</summary>
    public async Task<(FamilySession? Session, BrokerResponse? Refusal)> EnterAsync(BrokerRequest request, SessionRequest? session, bool asAdmin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (asAdmin)
        {
            var (admin, refused) = await adminGate.EnterAsync(request, session, cancellationToken);
            if (admin is null)
            {
                return (null, refused);
            }

            var current = Policy;
            if (!current.Enabled || !kids.Directory.FamilyAvailable)
            {
                LogRefused(logger, admin.Account.SamAccountName, request.Operation, "-", current.Enabled ? "direct LDAP mode" : "family accounts are turned off");
                return (null, Disabled(request, current.Enabled));
            }

            return (new FamilySession(admin.Account, admin.Ticket, admin), null);
        }

        if (await sessions.ResolveSessionAsync(session, cancellationToken) is not { } resolved)
        {
            return (null, SessionResolver.InvalidSession(request));
        }

        var parentPolicy = Policy;
        if (!parentPolicy.Enabled || !parentPolicy.ParentsCanManage || !kids.Directory.FamilyAvailable)
        {
            LogRefused(logger, resolved.Account.SamAccountName, request.Operation, "-",
                !parentPolicy.Enabled ? "family accounts are turned off" : !parentPolicy.ParentsCanManage ? "parents may not manage their kids" : "direct LDAP mode");
            return (null, Disabled(request, parentPolicy.Enabled && parentPolicy.ParentsCanManage));
        }

        // A kid is never anyone's parent, whatever their account says.
        if (FamilyKids.InKidOus(resolved.Account.DistinguishedName, parentPolicy))
        {
            LogRefused(logger, resolved.Account.SamAccountName, request.Operation, "-", "the account is inside the kids' OUs itself");
            return (null, BrokerResponse.Fail(request.Id, FamilyErrorCodes.Disabled, "My family isn't available for your account."));
        }

        return (new FamilySession(resolved.Account, resolved.Ticket, null), null);
    }

    /// <summary>
    /// The kid as read now, once every rule for <paramref name="actor"/> passed; otherwise the refusal. A parent gets the same
    /// answer for an account that doesn't exist, isn't their kid or is outside the kids' OUs.
    /// </summary>
    public async Task<(FamilyKidEntry? Kid, BrokerResponse? Refusal)> KidAsync(
        BrokerRequest request, FamilySession actor, FamilyPolicy current, Guid id, string action, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(current);
        var name = actor.Account.SamAccountName;
        var kid = await kids.ReadAsync(id, current, cancellationToken);
        if (kid is null)
        {
            LogRefused(logger, name, action, id.ToString("D"), "no such user");
            return (null, NotFound(request));
        }

        AuditScope.AddTarget(kid.Id, kid.Sid);
        if (string.Equals(kid.Sid, actor.Account.Sid, StringComparison.OrdinalIgnoreCase))
        {
            LogRefused(logger, name, action, kid.Label, "their own account");
            return (null, NotFound(request));
        }

        if (!actor.IsAdmin && !FamilyKids.IsParentOf(kid, actor.Account))
        {
            LogRefused(logger, name, action, kid.Label, kid.ParentsTruncated ? "its parent list couldn't be read whole" : "they aren't its parent");
            return (null, NotFound(request));
        }

        if (!actor.IsAdmin && !FamilyKids.InKidOus(kid.Entry.DistinguishedName, current))
        {
            LogRefused(logger, name, action, kid.Label, "it isn't in the kids' OUs");
            return (null, NotFound(request));
        }

        if (await kids.RefusalAsync(kid, current, cancellationToken) is { } reason)
        {
            LogRefused(logger, name, action, kid.Label, reason);
            return (null, BrokerResponse.Fail(request.Id, FamilyErrorCodes.Protected, actor.IsAdmin ? ProtectedMessage : ProtectedForParentsMessage));
        }

        return (kid, null);
    }

    /// <summary>Whether the session counts as a recent sign-in for setting a password.</summary>
    public bool HasRecentSignIn(FamilySession actor, FamilyPolicy current)
    {
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(current);
        return actor.Admin is { } admin ? adminGate.HasRecentSignIn(admin, ConfirmGroup.Family) : adminGate.IsRecentSignIn(actor.Ticket, ConfirmGroup.Family, current.MaxSignInAge);
    }

    public static BrokerResponse NotFound(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return BrokerResponse.Fail(request.Id, FamilyErrorCodes.NotFound, NotFoundMessage);
    }

    private static BrokerResponse Disabled(BrokerRequest request, bool directLdap) =>
        BrokerResponse.Fail(request.Id, FamilyErrorCodes.Disabled, directLdap
            ? "Family accounts need the SHIP broker on a domain controller."
            : "Family accounts are turned off here.");

    [LoggerMessage(EventId = 7661, Level = LogLevel.Warning, Message = "Family accounts: {Account} refused ({Action}) for {Target}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string action, string target, string reason);
}
