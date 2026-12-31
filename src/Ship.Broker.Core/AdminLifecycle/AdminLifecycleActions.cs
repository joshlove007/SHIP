using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// The shared path of copying, renaming, moving and deleting: the admin check, reading targets as the admin, the
/// critical-object, protected-account and recent sign-in rules, and the audit events (7201 to 7204), which name the
/// admin, the action and the object by name, objectGUID and DN, never attribute values or passwords.
/// </summary>
public sealed partial class AdminLifecycleActions(
    AdminGate gate, AdminObjects objects, IAdminLifecycleDirectory directory, IOptionsMonitor<AdminLifecyclePolicy> policy,
    ILogger<AdminLifecycleActions> logger)
{
    public AdminGate Gate => gate;

    public AdminObjects Objects => objects;

    public IAdminLifecycleDirectory Directory => directory;

    /// <summary>
    /// The lifecycle policy as it is now. Throws when the section can't be used (it breaks its rules), so the operations that
    /// need it refuse rather than fall back to defaults.
    /// </summary>
    public AdminLifecyclePolicy Policy => policy.CurrentValue;

    /// <summary>The admin, once the session, the admin group and the directory connection allow the console; otherwise the refusal.</summary>
    public async Task<(AdminSession? Admin, BrokerResponse? Refusal)> EnterAsync(BrokerRequest request, SessionRequest? session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, refusal);
        }

        return objects.Unavailable(request, admin) is { } unavailable ? (null, unavailable) : (admin, null);
    }

    /// <summary>The target read as the admin, or the refusal (logged) when it doesn't exist or the admin can't see it.</summary>
    public async Task<(AdminObjectState? Target, BrokerResponse? Refusal)> ReadAsync(
        BrokerRequest request, AdminSession admin, AdminTarget target, string action, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(target);
        if (await objects.ReadAsync(admin.Account, target, cancellationToken) is { } state)
        {
            return await PlaceProblemAsync(admin, state, cancellationToken) is { } elsewhere
                ? (null, Refuse(request, admin, action, state, AdminErrorCodes.WrongKind, elsewhere, "not in the domain partition"))
                : (state, null);
        }

        LogRefused(logger, admin.Account.SamAccountName, action, target.ToString(), "no such object, or not visible to the admin");
        return (null, BrokerResponse.Fail(request.Id, AdminErrorCodes.NotFound, "That object doesn't exist, or you can't see it."));
    }

    /// <summary>
    /// The shared rules for an object the action touches: SHIP never changes critical objects, protected ones (adminCount=1)
    /// follow <see cref="AdminPolicy.AllowProtectedAccounts"/> and need a recent sign-in, and so does anything
    /// <paramref name="needsRecentSignIn"/>. Null when they pass; otherwise the refusal, logged.
    /// </summary>
    public async Task<BrokerResponse?> CheckAsync(
        BrokerRequest request, AdminSession admin, AdminObjectState state, string action, bool needsRecentSignIn, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        if (await RuleAsync(admin, state, needsRecentSignIn, cancellationToken) is { } refused)
        {
            return Refuse(request, admin, action, state, refused.Code, refused.Message, refused.Reason);
        }

        return null;
    }

    /// <summary>The shared rules as a refusal (code, message for the admin, reason for the log), without logging it.</summary>
    public async Task<(string Code, string Message, string Reason)?> RuleAsync(
        AdminSession admin, AdminObjectState state, bool needsRecentSignIn, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        if (state.Details.IsCritical)
        {
            return (AdminErrorCodes.ProtectedAccount,
                "SHIP never changes this object. It's critical to the domain (for example krbtgt, a domain controller or a system container).", "critical object");
        }

        var isProtected = state.Details.Summary.IsProtected;
        if (isProtected && !gate.Policy.AllowProtectedAccounts)
        {
            return (AdminErrorCodes.ProtectedAccount, "Changes to protected accounts and groups (such as Domain Admins) are turned off on this broker.",
                "protected object (adminCount=1) and the policy doesn't allow it");
        }

        var always = isProtected || AdminSelfChanges.IsSelf(admin, state.Details.Summary.Kind, state.Id, state.Details.Sid) ||
            await gate.StaleForAdminAccountAsync(admin, state.Details.Summary.Kind, state.Details.Sid, cancellationToken);
        return (always ? !gate.HasStrictRecentSignIn(admin) : needsRecentSignIn && !gate.HasRecentSignIn(admin)) ? RecentSignInNeeded(admin) : null;
    }

    public static (string Code, string Message, string Reason) RecentSignInNeeded(AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return (AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.",
            admin.Ticket.SignedInAt is { } signedIn
                ? $"signed in {signedIn:u}, longer ago than the policy allows for this action"
                : "the session's sign-in time is unknown (Entra didn't send auth_time), so it doesn't count as recent");
    }

    /// <summary>Whether this is the group <c>Admin:Group</c> names, by sAMAccountName or DN.</summary>
    public bool IsAdminGroup(AdminObjectKind kind, string? samAccountName, string distinguishedName)
    {
        return kind == AdminObjectKind.Group && gate.Policy.IsAdminGroup(samAccountName, distinguishedName);
    }

    /// <summary>Whether <c>Admin:Group</c> names the admin group by this sAMAccountName.</summary>
    public bool NamesAdminGroup(string? samAccountName) =>
        samAccountName is not null && string.Equals(gate.Policy.Group?.Trim(), samAccountName, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether changing the DN of <paramref name="state"/> (a rename or move of it, or of an OU it's in) would stop
    /// <c>Admin:Group</c> finding the admin group, because the policy names the group by a DN at or under it.
    /// </summary>
    public bool MovesAdminGroup(AdminObjectState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var configured = gate.Policy.Group?.Trim();
        return !string.IsNullOrEmpty(configured) && configured.Contains('=', StringComparison.Ordinal) &&
               LdapDn.IsWithin(configured, state.Entry.DistinguishedName);
    }

    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, AdminObjectState state, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        // However many objects the request read before, its event names this one.
        Operations.AuditScope.AddPrimaryTarget(state.Id, state.Details.Sid);
        LogRefused(logger, admin.Account.SamAccountName, action, Label(state), reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    /// <summary>A refusal that isn't about one object (the request as a whole), logged.</summary>
    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, string target, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, action, target, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    /// <summary>Logs a refusal of the request without building a response (the exception that follows says the rest).</summary>
    public void Refused(AdminSession admin, string action, string target, string reason)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, action, target, reason);
    }

    /// <summary>Logs a refusal of one object in a request that goes on with the others, and returns its outcome.</summary>
    public AdminLifecycleOutcome Skipped(AdminSession admin, string action, AdminObjectState state, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        Operations.AuditScope.AddPrimaryTarget(state.Id, state.Details.Sid);
        LogRefused(logger, admin.Account.SamAccountName, action, Label(state), reason);
        return new AdminLifecycleOutcome(state.Id, state.Details.Summary.Name, false, code, message);
    }

    public void Done(AdminSession admin, string action, string target, string details)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogDone(logger, admin.Account.SamAccountName, action, target, details);
    }

    public void Partial(AdminSession admin, string action, string target, string what)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogPartial(logger, admin.Account.SamAccountName, action, target, what);
    }

    /// <summary>What a change that didn't go through means for the admin: (code, message, reason for the log).</summary>
    public static (string Code, string Message, string Reason) Describe(AdminChangeOutcome outcome) => outcome switch
    {
        AdminChangeOutcome.NotFound => (AdminErrorCodes.NotFound, "That object doesn't exist anymore, or you can't see it.", "the object disappeared before the change"),
        AdminChangeOutcome.AccessDenied => (AdminErrorCodes.AccessDenied, "Active Directory says you don't have permission to do that.", "Active Directory denied access"),
        AdminChangeOutcome.Conflict => (AdminErrorCodes.ChangedMeanwhile, "It changed since you opened it. Reload and try again.", "the object changed meanwhile"),
        AdminChangeOutcome.NameTaken => (AdminLifecycleErrorCodes.NameTaken, "Something there already has that name. Choose another one.", "the name is taken"),
        AdminChangeOutcome.ValueRejected => (AdminErrorCodes.ValueRejected, "Active Directory refused that. Check the names and values fit what it expects.", "Active Directory refused a value"),
        AdminChangeOutcome.PasswordRejected => (AdminErrorCodes.PasswordRejected,
            "The password doesn't meet the domain's rules. Make it longer or more complex.", "the password breaks a domain rule"),
        _ => (BrokerErrorCodes.BrokerError, "The directory couldn't make the change. The broker's event log has the details.", "the directory reported an error"),
    };

    public BrokerResponse Failed(BrokerRequest request, AdminSession admin, string action, AdminObjectState state, AdminChangeOutcome outcome)
    {
        var (code, message, reason) = Describe(outcome);
        return Refuse(request, admin, action, state, code, message, reason);
    }

    /// <summary>How the audit log names an object: its name, objectGUID and DN.</summary>
    public static string Label(AdminObjectState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        return $"{state.Details.Summary.SamAccountName ?? state.Details.Summary.Name} ({state.Id:D}, {state.Entry.DistinguishedName})";
    }

    /// <summary>Everything inside an object, for deleting it.</summary>
    public const string EverythingInside = "(objectClass=*)";

    /// <summary>
    /// What inside an OU makes moving or renaming it sensitive: protected accounts (adminCount=1) and objects that may be
    /// critical (marked so by Windows, krbtgt accounts, domain controllers and read-only DCs). Each match is then checked
    /// exactly like a target.
    /// </summary>
    public const string RiskyInside =
        "(|(adminCount=1)(isCriticalSystemObject=TRUE)(sAMAccountName=krbtgt*)(userAccountControl:1.2.840.113556.1.4.804:=67117056))";

    /// <summary>The most sensitive objects inside an OU SHIP checks before moving or renaming it; more are refused.</summary>
    public const int MaxRiskyInside = 1000;

    /// <summary>What's inside an object (every level), as far as SHIP's rules go.</summary>
    /// <param name="Ids">The objectGUIDs found, to compare with what the admin can see.</param>
    /// <param name="Groups">The SIDs of the groups found; null for a group whose SID couldn't be read.</param>
    public sealed record Inside(
        int Count, bool Truncated, int ProtectedFromDeletion, int Critical, int ProtectedAccounts, bool HoldsAdminGroup, bool HoldsAdmin, IReadOnlySet<Guid> Ids,
        IReadOnlyList<string?> Groups)
    {
        public bool Any => Count > 0 || Truncated;
    }

    /// <summary>
    /// What's inside <paramref name="state"/> that matches <paramref name="filter"/>, read as the broker: Active Directory
    /// moves and tree-deletes everything inside an object whatever the admin can see, so the rules must see it all too.
    /// Protection from accidental deletion that can't be read counts as set.
    /// </summary>
    public async Task<Inside> InsideAsync(AdminSession admin, AdminObjectState state, string filter, int maxEntries, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        var subtree = await directory.ReadSubtreeAsync(state.Id, filter, objects.Rules.Without(AdminObjects.SummaryAttributes), maxEntries, cancellationToken);
        var (guarded, critical, protectedAccounts, holdsGroup, holdsAdmin) = (0, 0, 0, false, false);
        var ids = new HashSet<Guid>();
        var groups = new List<string?>();
        foreach (var child in subtree.Entries)
        {
            var entry = child.Entry;
            guarded += child.ProtectedFromDeletion != false ? 1 : 0;
            if (AdminObjects.ToSummary(entry) is not { } item)
            {
                // Something SHIP can't make out counts as critical: it isn't moved or deleted blind.
                critical++;
                continue;
            }

            ids.Add(item.Id);
            var sid = AdminObjectText.SidText(entry.Bytes("objectSid"));
            if (item.Kind == AdminObjectKind.Group)
            {
                groups.Add(sid);
            }

            protectedAccounts += item.IsProtected ? 1 : 0;
            holdsGroup |= IsAdminGroup(item.Kind, item.SamAccountName, entry.DistinguishedName);
            holdsAdmin |= AdminSelfChanges.IsSelf(admin, item.Kind, item.Id, sid);
            critical += AdminObjectText.IsCriticalObject(item.Kind, entry.DistinguishedName, sid, item.SamAccountName, entry.Number("userAccountControl"),
                DirectoryText.AccountAttributeText.IsCriticalSystemObject(entry.Text("isCriticalSystemObject"))) ? 1 : 0;
        }

        return new Inside(subtree.Entries.Count, subtree.More, guarded, critical, protectedAccounts, holdsGroup, holdsAdmin, ids, groups);
    }

    /// <summary>
    /// For an OU or container being moved or renamed (which moves everything inside it): the refusal when something inside is
    /// critical, protected while the policy turns that off, or too much to check; whether it needs a recent sign-in because
    /// protected accounts are inside; and whether the admin's own account is inside. Other objects get none of these.
    /// </summary>
    public async Task<InsideRule> InsideRuleAsync(AdminSession admin, AdminObjectState state, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        if (!AdminObjectText.IsContainer(state.Details.Summary.Kind))
        {
            return new InsideRule(null, false, false);
        }

        // The admin's own account by SID too, wherever it is inside (AD takes SIDs as text in filters).
        var filter = $"(|{RiskyInside}(objectSid={Ship.Broker.Core.DirectoryText.LdapFilter.Escape(admin.Account.Sid)}))";
        var inside = await InsideAsync(admin, state, filter, MaxRiskyInside, cancellationToken);
        if (inside.Truncated)
        {
            return new InsideRule((AdminLifecycleErrorCodes.TooMany, $"More than {MaxRiskyInside} protected accounts are inside it, more than SHIP checks. Move them in smaller steps.",
                "too many protected objects inside to check"), false, inside.HoldsAdmin);
        }

        if (inside.Critical > 0)
        {
            return new InsideRule((AdminErrorCodes.ProtectedAccount, "Something inside it is critical to the domain (such as a domain controller), so SHIP doesn't move or rename it.",
                "critical objects inside"), false, inside.HoldsAdmin);
        }

        if (inside.ProtectedAccounts > 0 && !gate.Policy.AllowProtectedAccounts)
        {
            return new InsideRule((AdminErrorCodes.ProtectedAccount, "Protected accounts or groups (such as Domain Admins members) are inside it, and changes to them are turned off on this broker.",
                "protected accounts inside and the policy doesn't allow changing them"), false, inside.HoldsAdmin);
        }

        return new InsideRule(null, inside.ProtectedAccounts > 0, inside.HoldsAdmin);
    }

    /// <param name="Refusal">Why it can't move or be renamed because of what's inside, or null.</param>
    public sealed record InsideRule((string Code, string Message, string Reason)? Refusal, bool NeedsRecentSignIn, bool HoldsAdmin);

    /// <summary>
    /// Why SHIP leaves the object alone because of where it is, or null: it must be in this domain's own part of the directory
    /// (not Configuration, Schema or the DNS application partitions, which a GUID can name too), outside System and Domain
    /// Controllers.
    /// </summary>
    public async Task<string?> PlaceProblemAsync(AdminSession admin, AdminObjectState state, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(state);
        var dn = state.Entry.DistinguishedName;
        return !AdminLifecycleText.IsInDomainPartition(dn, await DomainDnAsync(admin, cancellationToken))
            ? "SHIP only works with objects in the domain itself, not in other parts of the directory."
            : null;
    }

    private string? _domainDn;

    /// <summary>The domain's DN, read once (as the first admin who needs it).</summary>
    private async Task<string> DomainDnAsync(AdminSession admin, CancellationToken cancellationToken)
    {
        if (_domainDn is { } known)
        {
            return known;
        }

        var domain = await objects.Directory.ReadAsync(admin.Account, null, ["objectGUID"], 1, cancellationToken)
            ?? throw new InvalidOperationException("The domain object couldn't be read.");
        return _domainDn = domain.DistinguishedName;
    }

    [LoggerMessage(EventId = 7201, Level = LogLevel.Information, Message = "Admin {Admin}: {Action} of {Target} succeeded: {Details}.")]
    private static partial void LogDone(ILogger logger, string admin, string action, string target, string details);

    [LoggerMessage(EventId = 7202, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} of {Target} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string target, string reason);

    [LoggerMessage(EventId = 7204, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} of {Target} only partly applied: {What}.")]
    private static partial void LogPartial(ILogger logger, string admin, string action, string target, string what);
}
