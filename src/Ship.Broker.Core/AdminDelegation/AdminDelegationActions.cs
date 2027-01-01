using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// The shared path of the Permissions tab and the Delegate control wizard: the admin check, reading objects and
/// permissions as the admin, the rules for where SHIP changes permissions and for whom, naming SIDs, and the audit events
/// (7530 to 7536), which name the admin, the object and each entry added or removed, never secrets.
/// </summary>
public sealed partial class AdminDelegationActions(
    AdminGate gate,
    AdminObjects objects,
    AdminLifecycleActions lifecycle,
    IAdminDelegationDirectory directory,
    AccessNameCache names,
    IOptionsMonitor<AdminDelegationPolicy> policy,
    IOptionsMonitor<HelpdeskPolicy> helpdesk,
    IOptionsMonitor<SecurityQuestionsPolicy> questions,
    IOptionsMonitor<AuthenticatorPolicy> authenticator,
    IOptionsMonitor<Passkeys.PasskeyPolicy> passkeys,
    IOptionsMonitor<FamilyPolicy> family,
    AdminGroupRoutes routes,
    ILogger<AdminDelegationActions> logger)
{
    /// <summary>The most SIDs a permissions list looks up by name; the rest are shown as SIDs.</summary>
    public const int MaxNamed = 150;

    /// <summary>How often a change is tried again, from a fresh read with every check, when the permissions changed meanwhile.</summary>
    public const int MaxAttempts = 3;

    // Enough for every objectClass value of a trustee (its kind comes from them); summaries have no long lists.
    private const int MaxSummaryValues = 50;

    public AdminGate Gate => gate;

    public AdminObjects Objects => objects;

    public IAdminDelegationDirectory Directory => directory;

    /// <summary>
    /// The Helpdesk preset as the broker policy is now. The other features' sections are read leniently: one that can't be used
    /// leaves the preset unavailable (the Helpdesk section) or without that attribute (security questions, authenticators),
    /// never with more.
    /// </summary>
    public (DelegationTasks.DelegationTask? Task, string? Unavailable) HelpdeskTask() =>
        DelegationTasks.Helpdesk(helpdesk.CurrentOrNull(), questions.CurrentOrNull(), authenticator.CurrentOrNull(), passkeys.CurrentOrNull());

    /// <summary>A task by key: one of the common tasks, or the Helpdesk preset; with why it can't be used, when it can't.</summary>
    public (DelegationTasks.DelegationTask? Task, string? Unavailable) Task(string key) => key switch
    {
        DelegationTasks.HelpdeskKey => HelpdeskTask(),
        DelegationTasks.FamilyKey => FamilyTask() is { Task: null, Unavailable: null } ? (null, "Family accounts are turned off.") : FamilyTask(),
        _ => (DelegationTasks.Find(key), null),
    };

    /// <summary>The Family preset as the broker policy is now; the Family section is read leniently (unusable: unavailable, never more).</summary>
    public (DelegationTasks.DelegationTask? Task, string? Unavailable) FamilyTask() => DelegationTasks.Family(family.CurrentOrNull());

    /// <summary>Every task the wizard offers now: the Helpdesk preset (when it can be used) first, then the common tasks.</summary>
    public IReadOnlyList<DelegationTasks.DelegationTask> Tasks =>
        [.. HelpdeskTask().Task is { } preset ? [preset] : Array.Empty<DelegationTasks.DelegationTask>(), .. FamilyTask().Task is { } kids ? [kids] : Array.Empty<DelegationTasks.DelegationTask>(), .. DelegationTasks.All];

    /// <summary>
    /// The delegation policy as it is now. Throws when the section can't be used (it breaks its rules), so the wizard and
    /// removals refuse rather than fall back to defaults.
    /// </summary>
    public AdminDelegationPolicy Policy => policy.CurrentValue;

    /// <summary>The policy, or null when the section can't be used: the Permissions tab works without it (it only hides the wizard then).</summary>
    public AdminDelegationPolicy? PolicyOrNull => policy.CurrentOrNull();

    public Task<AccessNameCatalog> NamesAsync(AdminSession admin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return names.GetAsync(admin.Account, cancellationToken);
    }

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

    /// <summary>The object read as the admin, or the refusal (logged) when it doesn't exist or the admin can't see it.</summary>
    public async Task<(AdminObjectState? State, BrokerResponse? Refusal)> ReadAsync(
        BrokerRequest request, AdminSession admin, AdminTarget target, string action, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(target);
        if (await objects.ReadAsync(admin.Account, target, cancellationToken) is { } state)
        {
            return (state, null);
        }

        LogRefused(logger, admin.Account.SamAccountName, action, target.ToString(), "no such object, or not visible to the admin");
        return (null, AdminObjectActions.NotFound(request));
    }

    /// <summary>
    /// The object's owner and DACL as the admin can read them, or the refusal (logged): the admin can't read them, or they
    /// aren't in a form SHIP can read.
    /// </summary>
    public async Task<(SecurityDescriptorData? Descriptor, BrokerResponse? Refusal)> ReadSecurityAsync(
        BrokerRequest request, AdminSession admin, AdminObjectState state, string action, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        if (await directory.ReadSecurityAsync(admin.Account, state.Id, cancellationToken) is not { } bytes)
        {
            return (null, Refuse(request, admin, action, state, AdminDelegationErrorCodes.PermissionsUnreadable,
                "You can't read this object's permissions. Active Directory needs you to have Read permissions on it.", "the admin can't read the permissions"));
        }

        try
        {
            return (SecurityDescriptorData.Parse(bytes), null);
        }
        catch (FormatException ex)
        {
            return (null, Refuse(request, admin, action, state, AdminDelegationErrorCodes.PermissionsUnreadable,
                "SHIP can't read these permissions. Look at them in ADUC instead.", "the security descriptor isn't one SHIP can read: " + ex.Message));
        }
    }

    /// <summary>
    /// Why SHIP doesn't change this object's permissions, or null: only OUs, never the domain itself, AdminSDHolder, System,
    /// Domain Controllers or anything Windows marks as critical.
    /// </summary>
    public static string? TargetProblem(AdminObjectState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.Details.Summary.Kind != AdminObjectKind.OrganizationalUnit)
        {
            return state.Details.Summary.Kind == AdminObjectKind.Domain
                ? "SHIP never changes the permissions of the domain itself. Delegate on an OU instead."
                : "Delegate control works on OUs. SHIP doesn't change the permissions of containers, system objects or accounts.";
        }

        return state.Details.IsCritical || AdminLifecycleText.IsInSystemArea(state.Entry.DistinguishedName)
            ? "This OU is critical to the domain (such as Domain Controllers), so SHIP never changes its permissions."
            : null;
    }

    /// <summary>
    /// What's inside the OU that matters for permissions inherited by everything in it, read as the broker so objects the
    /// admin can't see count too: something critical (a domain controller, krbtgt) refuses, too much to check refuses, and
    /// protected accounts (which don't inherit, because of AdminSDHolder) are mentioned.
    /// </summary>
    public async Task<(DelegationRules.Refusal? Refusal, IReadOnlyList<string> Notes)> InsideAsync(AdminSession admin, AdminObjectState state, CancellationToken cancellationToken)
    {
        var inside = await lifecycle.InsideAsync(admin, state, AdminLifecycleActions.RiskyInside, AdminLifecycleActions.MaxRiskyInside, cancellationToken);
        if (inside.Truncated)
        {
            return (new DelegationRules.Refusal(AdminDelegationErrorCodes.TooMany,
                $"More than {AdminLifecycleActions.MaxRiskyInside} protected accounts are inside this OU, more than SHIP checks. Delegate on a smaller OU.",
                "too many protected objects inside to check"), []);
        }

        if (inside.Critical > 0)
        {
            return (new DelegationRules.Refusal(AdminErrorCodes.ProtectedAccount,
                "Something inside this OU is critical to the domain (such as a domain controller), so SHIP doesn't delegate control of it.",
                "critical objects inside"), []);
        }

        return (null, inside.ProtectedAccounts > 0
            ? [$"{inside.ProtectedAccounts} protected account{(inside.ProtectedAccounts == 1 ? " is" : "s are")} inside (such as members of Domain Admins). Active Directory keeps their permissions as AdminSDHolder's, so they don't get these permissions."]
            : []);
    }

    /// <summary>
    /// The trustees named in a request, read as the admin: users, groups, computers and service accounts in the domain (never
    /// krbtgt, domain controllers, guests or anonymous), or Everyone and Authenticated Users. Groups that hold everyone need
    /// the policy to allow them.
    /// </summary>
    public async Task<(IReadOnlyList<AdminTrustee> Trustees, DelegationRules.Refusal? Refusal)> TrusteesAsync(
        AdminSession admin, IReadOnlyList<string> keys, AdminDelegationPolicy current, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(current);
        var trustees = new List<AdminTrustee>();
        foreach (var key in keys)
        {
            AdminTrustee trustee;
            if (key == AdminDelegationRequest.Everyone || key == AdminDelegationRequest.AuthenticatedUsers)
            {
                var sid = key == AdminDelegationRequest.Everyone ? SecurityIdentifiers.Everyone : SecurityIdentifiers.AuthenticatedUsers;
                trustee = new AdminTrustee(sid, SecurityIdentifiers.WellKnown[sid], IsBroad: true);
            }
            else
            {
                if (AdminTarget.Parse(key) is not { ObjectGuid: not null } target || await objects.ReadAsync(admin.Account, target, cancellationToken) is not { } state)
                {
                    return ([], new DelegationRules.Refusal(AdminErrorCodes.NotFound, "Someone you picked doesn't exist anymore, or you can't see them.", $"trustee {key} not found"));
                }

                var summary = state.Details.Summary;
                if (summary.Kind is not (AdminObjectKind.User or AdminObjectKind.Group or AdminObjectKind.Computer or AdminObjectKind.ServiceAccount) ||
                    SecurityIdentifiers.Canonical(state.Details.Sid) is not { } sid)
                {
                    return ([], new DelegationRules.Refusal(AdminErrorCodes.WrongKind, $"{summary.Name} can't be given permissions: pick users, groups or computers.",
                        $"trustee {state.Label} isn't a security principal"));
                }

                // Distribution groups never get into anyone's token, so permissions for them would do nothing.
                if (state.Details.Group is { IsSecurity: false })
                {
                    return ([], new DelegationRules.Refusal(AdminErrorCodes.WrongKind, $"{summary.Name} is a distribution group, which can't be given permissions. Pick a security group.",
                        $"trustee {state.Label} is a distribution group"));
                }

                if (state.Details.IsCritical || SecurityIdentifiers.IsNeverGranted(sid))
                {
                    return ([], new DelegationRules.Refusal(AdminErrorCodes.ProtectedAccount, $"SHIP never gives permissions to {summary.Name}.",
                        $"trustee {state.Label} is critical, a guest or anonymous"));
                }

                trustee = new AdminTrustee(sid, summary.SamAccountName ?? summary.Name, summary.Id, summary.Kind, SecurityIdentifiers.IsBroad(sid), SecurityIdentifiers.IsPrivileged(sid));
            }

            if (trustee.IsBroad && !current.AllowBroadTrustees)
            {
                return ([], new DelegationRules.Refusal(AdminDelegationErrorCodes.BroadTrusteeDisabled,
                    $"{trustee.Name} holds (nearly) every account, and giving such groups permissions is turned off on this broker.", $"broad trustee {trustee.Name} and the policy doesn't allow it"));
            }

            if (trustees.All(known => !string.Equals(known.Sid, trustee.Sid, StringComparison.OrdinalIgnoreCase)))
            {
                trustees.Add(trustee);
            }
        }

        return (trustees, null);
    }

    /// <summary>
    /// Who each SID is, as the admin can see it: well-known names (Everyone, SYSTEM, the Builtin groups), objects in the
    /// domain by SID, and the SID itself for anything else. At most <see cref="MaxNamed"/> are looked up.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, AdminTrustee>> NameAsync(AdminSession admin, IEnumerable<string> sids, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(sids);
        var named = new Dictionary<string, AdminTrustee>(StringComparer.OrdinalIgnoreCase);
        var lookups = 0;
        foreach (var sid in sids.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var broad = SecurityIdentifiers.IsBroad(sid);
            var privileged = SecurityIdentifiers.IsPrivileged(sid);
            if (SecurityIdentifiers.WellKnown.TryGetValue(sid, out var known))
            {
                named[sid] = new AdminTrustee(sid, known, IsBroad: broad, IsPrivileged: privileged);
                continue;
            }

            if (lookups < MaxNamed && AdminTarget.Parse(sid) is { } target)
            {
                lookups++;
                if (await objects.ReadInDomainAsync(admin.Account, target, objects.Rules.Without(AdminObjects.SummaryAttributes), MaxSummaryValues, cancellationToken) is { } entry &&
                    AdminObjects.ToSummary(entry) is { } summary)
                {
                    named[sid] = new AdminTrustee(sid, summary.SamAccountName ?? summary.Name, summary.Id, summary.Kind, broad, privileged);
                    continue;
                }
            }

            named[sid] = new AdminTrustee(sid, sid, IsBroad: broad, IsPrivileged: privileged);
        }

        return named;
    }

    /// <summary>
    /// The answer once a delegation or a removal was written: the permissions as they are now, flagged when the write's own
    /// read-back didn't confirm it; or, when they can't be read now, that the change was saved anyway (never that it failed,
    /// which would invite trying it again).
    /// </summary>
    public async Task<BrokerResponse> AfterWriteAsync(BrokerRequest request, AdminSession admin, AdminObjectState state, bool unverified, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        AdminPermissions? permissions;
        try
        {
            permissions = await directory.ReadSecurityAsync(admin.Account, state.Id, cancellationToken) is { } bytes
                ? await PermissionsAsync(admin, state, SecurityDescriptorData.Parse(bytes), cancellationToken)
                : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            permissions = null;
        }

        return permissions is not null
            ? BrokerResponse.Ok(request.Id, permissions with { Unverified = unverified })
            : BrokerResponse.Fail(request.Id, AdminErrorCodes.SavedButUnreadable, "The change was saved, but SHIP couldn't read the permissions back. Reload the page to see them.");
    }

    /// <summary>
    /// The Permissions tab for an object: the owner and each entry decoded, risky ones flagged, and the entries the wizard can
    /// take back marked with the common task they belong to.
    /// </summary>
    public async Task<AdminPermissions> PermissionsAsync(AdminSession admin, AdminObjectState state, SecurityDescriptorData descriptor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(descriptor);
        var catalog = await NamesAsync(admin, cancellationToken);
        var trustees = await NameAsync(admin, descriptor.Entries.Select(entry => entry.Sid).Prepend(descriptor.Owner).OfType<string>(), cancellationToken);
        var current = PolicyOrNull;
        var problem = TargetProblem(state);
        var canChange = current?.AllowDelegation == true && problem is null;
        var candidates = descriptor.Entries.Select(entry => canChange && IsRemovable(entry)).ToList();

        // An entry for an admin's route into the console, or for an account SHIP can't follow, is refused when taken back
        // (AdminDelegationRemoveOperation), so it isn't offered either.
        var routeChecks = canChange
            ? await RoutesAsync(admin, descriptor.Entries.Where((entry, index) => candidates[index]).Select(entry => entry.Sid), cancellationToken)
            : new Dictionary<string, bool?>();
        var removable = descriptor.Entries.Select((entry, index) => candidates[index] && routeChecks.GetValueOrDefault(entry.Sid) == false).ToList();
        var tasks = TaskNames(Tasks, descriptor.Entries, removable, catalog);
        var isDomain = state.Details.Summary.Kind == AdminObjectKind.Domain;
        var entries = descriptor.Entries.Select((entry, index) => Describe(entry, trustees[entry.Sid], catalog, isDomain) with
        {
            Removable = removable[index],
            Task = tasks[index],
        }).ToList();
        var known = descriptor.Entries.All(entry => (entry.ObjectType is not { } type || catalog.Knows(type)) && (entry.InheritedObjectType is not { } inherited || catalog.Knows(inherited)));
        var blocker = canChange ? null
            : state.Details.Summary.Kind is AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container or AdminObjectKind.Domain
                ? problem ?? (current is null ? "The delegation settings on this broker can't be used right now." : "Delegate control is turned off on this broker.")
                : null;
        return new AdminPermissions(
            state.Details.Summary,
            descriptor.Owner is { } owner ? trustees[owner] : null,
            descriptor.InheritanceBlocked,
            entries,
            descriptor.Version,
            canChange,
            blocker,
            known);
    }

    /// <summary>
    /// For each SID: true when it's the admin's own, the admin group's or a security group's in it (an admin's route into
    /// the console, see <see cref="AdminGroupRoutes"/>), null when that can't be told (an account SHIP can't follow: deleted,
    /// in another domain, memberOf hidden), false otherwise. Worked out anew on every call, so a retry sees the groups and
    /// the admin group setting as they are now.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, bool?>> RoutesAsync(AdminSession admin, IEnumerable<string> sids, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(sids);
        var own = SecurityIdentifiers.Canonical(admin.Account.Sid);
        var distinct = sids.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var others = distinct.Where(sid => !string.Equals(sid, own, StringComparison.OrdinalIgnoreCase)).ToList();
        var answers = new Dictionary<string, bool?>(StringComparer.OrdinalIgnoreCase);
        if (others.Count > 0)
        {
            foreach (var (sid, isRoute) in await routes.AreRoutesAsync(admin, others, cancellationToken))
            {
                answers[sid] = isRoute;
            }
        }

        foreach (var sid in distinct.Except(others, StringComparer.OrdinalIgnoreCase))
        {
            answers[sid] = true;
        }

        return answers;
    }

    /// <summary>An entry decoded for the admin.</summary>
    public static AdminAccessEntry Describe(AccessEntry entry, AdminTrustee trustee, AccessNameCatalog catalog, bool isDomain)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(catalog);
        var rights = entry.IsKnownType ? AccessRights.Describe(entry.Mask, entry.ObjectType, catalog) : [$"Special (entry type {entry.Type})"];
        return new AdminAccessEntry(
            trustee,
            entry.IsAllow,
            rights,
            AccessRights.AppliesTo(entry.Flags, entry.InheritedObjectType, catalog),
            entry.IsInherited,
            Spec(entry),
            DelegationRules.Danger(entry, isDomain));
    }

    public static AdminAccessEntrySpec Spec(AccessEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return new AdminAccessEntrySpec(entry.Sid, entry.IsAllow, entry.Mask, entry.Flags, entry.ObjectType, entry.InheritedObjectType);
    }

    /// <summary>
    /// Whether SHIP takes this entry back: the object's own allow entry, inherited by what's below (as every entry the wizard
    /// adds is), for an account that isn't an admin, the system or part of how Windows works.
    /// </summary>
    public static bool IsRemovable(AccessEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return entry.IsAllow && entry.IsKnownType && !entry.IsInherited && entry.AppliesToChildren && !SecurityIdentifiers.IsSystemTrustee(entry.Sid);
    }

    /// <summary>
    /// Names the plan: the target, every planned entry and which of them are new (the ones the preview lists as added), so
    /// Apply can tell it's what the admin reviewed, including when an entry that was already there went meanwhile.
    /// </summary>
    public static string PlanToken(Guid target, IReadOnlyCollection<AccessEntry> planned, IReadOnlyCollection<AccessEntry> toAdd)
    {
        ArgumentNullException.ThrowIfNull(planned);
        ArgumentNullException.ThrowIfNull(toAdd);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(target.ToByteArray());
        foreach (var list in new[] { planned, toAdd })
        {
            // Each list is counted first, so no split of the same entries between the two names the same plan.
            hash.AppendData(BitConverter.GetBytes(list.Count));
            foreach (var entry in list)
            {
                hash.AppendData(entry.ToBytes());
            }
        }

        return Convert.ToHexString(hash.GetHashAndReset());
    }

    /// <summary>How the audit log lists entries: who, what, where it applies.</summary>
    public static string Summary(IEnumerable<AdminAccessEntry> entries) =>
        string.Join(" | ", entries.Select(entry => $"{(entry.Allow ? "allow" : "deny")} {entry.Trustee.Name} ({entry.Trustee.Sid}): {string.Join(", ", entry.Rights)}; {entry.AppliesTo}"));

    // For each removable entry, the common task it belongs to: every entry of the task is there for the same account.
    private static List<string?> TaskNames(IReadOnlyList<DelegationTasks.DelegationTask> known, IReadOnlyList<AccessEntry> entries, List<bool> removable, AccessNameCatalog catalog)
    {
        var tasks = new List<string?>(new string?[entries.Count]);
        foreach (var sid in entries.Where((entry, index) => removable[index]).Select(entry => entry.Sid).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            foreach (var task in known)
            {
                if (DelegationRules.TaskEntries(task, sid, catalog).Entries is not { } wanted)
                {
                    continue;
                }

                var found = wanted.Select(want => Enumerable.Range(0, entries.Count).FirstOrDefault(index => removable[index] && entries[index].SameAs(want), -1)).ToList();
                if (found.All(index => index >= 0))
                {
                    foreach (var index in found.Where(index => tasks[index] is null))
                    {
                        tasks[index] = task.Name;
                    }
                }
            }
        }

        return tasks;
    }

    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, AdminObjectState state, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        LogRefused(logger, admin.Account.SamAccountName, action, AdminLifecycleActions.Label(state), reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, AdminObjectState state, DelegationRules.Refusal refusal)
    {
        ArgumentNullException.ThrowIfNull(refusal);
        return Refuse(request, admin, action, state, refusal.Code, refusal.Message, refusal.Reason);
    }

    /// <summary>
    /// The shared rule for changes: a recent sign-in, whatever <see cref="AdminPolicy.ConfirmItsYou"/> says. Permissions on
    /// an OU reach everything under it, which can be the admin group or an admin's account, so every change to them asks.
    /// </summary>
    public BrokerResponse? RecentSignIn(BrokerRequest request, AdminSession admin, AdminObjectState state, string action)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (gate.HasStrictRecentSignIn(admin))
        {
            return null;
        }

        var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
        return Refuse(request, admin, action, state, code, message, reason);
    }

    public BrokerResponse Failed(BrokerRequest request, AdminSession admin, string action, AdminObjectState state, AdminChangeOutcome outcome)
    {
        var (code, message, reason) = outcome == AdminChangeOutcome.Conflict
            ? (AdminErrorCodes.ChangedMeanwhile, "Someone else changed these permissions at the same time. Reload them and try again.", "the permissions kept changing meanwhile")
            : AdminLifecycleActions.Describe(outcome);
        return Refuse(request, admin, action, state, code, message, reason);
    }

    public void Delegated(AdminSession admin, AdminObjectState state, IReadOnlyList<AdminTrustee> trustees, IReadOnlyList<AdminAccessEntry> added)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(trustees);
        var target = AdminLifecycleActions.Label(state);
        var who = string.Join(", ", trustees.Select(trustee => $"{trustee.Name} ({trustee.Sid})"));
        var what = added.Count == 0 ? "nothing new (every entry was already there)" : Summary(added);
        LogDelegated(logger, admin.Account.SamAccountName, target, who, what);
    }

    public void Risky(AdminSession admin, AdminObjectState state, IReadOnlyList<string> warnings)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        LogRisky(logger, admin.Account.SamAccountName, AdminLifecycleActions.Label(state), string.Join(" ", warnings));
    }

    public void Removed(AdminSession admin, AdminObjectState state, IReadOnlyList<AdminAccessEntry> removed)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        var target = AdminLifecycleActions.Label(state);
        var what = Summary(removed);
        LogRemoved(logger, admin.Account.SamAccountName, target, what);
    }

    /// <summary>
    /// A permissions write (logged as made, 7530 or 7532) whose read-back didn't match what was written: Active Directory
    /// rewrote an entry, or someone else wrote at the same moment. It isn't retried, since the change was made.
    /// </summary>
    public void Unverified(AdminSession admin, AdminObjectState state, string action)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        LogUnverified(logger, admin.Account.SamAccountName, action, AdminLifecycleActions.Label(state));
    }

    public void Estimated(AdminSession admin, AdminObjectState state, AdminObjectState principal)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(principal);
        var who = AdminLifecycleActions.Label(principal);
        var target = AdminLifecycleActions.Label(state);
        LogEstimated(logger, admin.Account.SamAccountName, who, target);
    }

    [LoggerMessage(EventId = 7530, Level = LogLevel.Information, Message = "Admin {Admin} delegated control of {Target} to {Trustees}: {Entries}.")]
    private static partial void LogDelegated(ILogger logger, string admin, string target, string trustees, string entries);

    [LoggerMessage(EventId = 7531, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} on {Target} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string target, string reason);

    [LoggerMessage(EventId = 7532, Level = LogLevel.Information, Message = "Admin {Admin} removed delegated permissions from {Target}: {Entries}.")]
    private static partial void LogRemoved(ILogger logger, string admin, string target, string entries);

    [LoggerMessage(EventId = 7534, Level = LogLevel.Warning, Message = "Admin {Admin} gave risky permissions on {Target}, after confirming: {Warnings}")]
    private static partial void LogRisky(ILogger logger, string admin, string target, string warnings);

    [LoggerMessage(EventId = 7535, Level = LogLevel.Information, Message = "Admin {Admin} estimated the effective access of {Principal} on {Target}.")]
    private static partial void LogEstimated(ILogger logger, string admin, string principal, string target);

    [LoggerMessage(EventId = 7536, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} on {Target} was written, but reading the permissions back showed something else (Active Directory changed an entry, or someone else wrote at the same moment).")]
    private static partial void LogUnverified(ILogger logger, string admin, string action, string target);
}
