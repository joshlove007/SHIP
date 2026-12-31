using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>A PSO as read for the console, and what the broker made of it.</summary>
/// <param name="Precedence">Null when it can't be read.</param>
/// <param name="Settings">Null when any setting can't be read.</param>
/// <param name="AppliesTo">msDS-PSOAppliesTo, as links (with objectGUIDs).</param>
/// <param name="AppliesToUnknown">Not every value was read (more than SHIP reads, or the broker policy hides the attribute).</param>
public sealed record PasswordSettingsObject(
    AdminEntry Entry,
    Guid Id,
    string Name,
    string? Description,
    int? Precedence,
    PasswordSettings? Settings,
    IReadOnlyList<AdminObjectLink> AppliesTo,
    bool AppliesToUnknown)
{
    /// <summary>How the audit log names it.</summary>
    public string Label => $"{Name} ({Id:D})";

    /// <summary>What an admin edits, or null when it can't all be read.</summary>
    public PasswordSettingsValues? Values => Precedence is { } precedence && Settings is { } settings ? new(precedence, Description, settings) : null;

    public PasswordSettingsSummary Summary => new(Id, Name, Description, Precedence, Settings, AppliesTo.Count, AppliesToUnknown);
}

/// <summary>
/// Reads fine-grained password policies as the admin and holds the rules every change to them follows: only PSOs in the
/// domain's Password Settings Container count, changes need the broker policy's permission and a recent sign-in, policies
/// that reach protected accounts follow <see cref="AdminPolicy.AllowProtectedAccounts"/>, and attributes the broker policy
/// hides or makes read-only are never written. Events 7480 to 7485 record every change and refusal, naming settings but
/// never values.
/// </summary>
public sealed partial class PasswordSettingsObjects(
    AdminGate gate,
    AdminObjects objects,
    IPasswordPolicyDirectory directory,
    AdminCreate.IAdminCreateDirectory creation,
    AdminLifecycle.IAdminLifecycleDirectory lifecycle,
    IOptionsMonitor<PasswordPoliciesPolicy> policy,
    ILogger<PasswordSettingsObjects> logger)
{
    public const string ContainerRdn = "CN=Password Settings Container,CN=System";

    // objectGUIDs looked up per search when resolving who a policy applies to.
    private const int ResolveChunk = 100;

    /// <summary>What the console reads of a PSO.</summary>
    public static IReadOnlyList<string> Attributes { get; } =
        ["objectGUID", "objectClass", "name", PasswordSettingsText.Description, "whenCreated", "whenChanged", .. PasswordSettingsText.SettingAttributes, PasswordSettingsText.AppliesTo];

    public AdminGate Gate => gate;

    public AdminObjects Objects => objects;

    /// <summary>Creates PSOs, as the admin.</summary>
    public AdminCreate.IAdminCreateDirectory Creation => creation;

    /// <summary>Deletes PSOs, as the admin.</summary>
    public AdminLifecycle.IAdminLifecycleDirectory Lifecycle => lifecycle;

    /// <summary>
    /// Whether the broker policy lets admins change policies, for showing it. A <c>PasswordPolicies</c> section that can't be
    /// used reads as "no", so the page still shows policies; the changes themselves read the section strictly.
    /// </summary>
    public bool ChangesAllowed => policy.CurrentOrNull()?.AllowChanges == true;

    // Built on every read so attributes the policy hides are never requested.
    private IReadOnlyList<string> Read => objects.Rules.Without(Attributes);

    /// <summary>Where every PSO of the domain lives; null when the domain can't be read.</summary>
    public async Task<string?> ContainerDnAsync(DirectoryAccount admin, CancellationToken cancellationToken) =>
        await objects.ReadInDomainAsync(admin, null, ["objectGUID"], 1, cancellationToken) is { } domain ? $"{ContainerRdn},{domain.DistinguishedName}" : null;

    /// <summary>The domain's own password and lockout settings, as the admin reads them; null when they can't all be read.</summary>
    public async Task<PasswordSettings?> ReadDomainAsync(DirectoryAccount admin, CancellationToken cancellationToken) =>
        await objects.ReadInDomainAsync(admin, null, objects.Rules.Without(["objectGUID", .. PasswordSettingsText.DomainAttributes]), 1, cancellationToken) is { } entry
            ? PasswordSettingsText.FromDomain(entry)
            : null;

    /// <summary>The Password Settings Container, when it's where it must be and the admin can read it.</summary>
    public async Task<(Guid Id, string DistinguishedName)?> ContainerAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        if (await ContainerDnAsync(admin, cancellationToken) is not { } expected ||
            await directory.ReadContainerAsync(admin, ["objectGUID", "objectClass"], cancellationToken) is not { } entry ||
            AdminObjects.Id(entry) is not { } id ||
            !entry.Texts("objectClass").Contains(PasswordSettingsText.ContainerClass, StringComparer.OrdinalIgnoreCase) ||
            !string.Equals(entry.DistinguishedName, expected, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return (id, entry.DistinguishedName);
    }

    /// <summary>
    /// The PSOs in the container, lowest precedence first, up to <see cref="PasswordPolicyOverview.MaxPolicies"/>; and whether
    /// some entries found couldn't be read as PSOs (their objectGUID or objectClass unreadable, say) and were left out.
    /// </summary>
    public async Task<(IReadOnlyList<PasswordSettingsObject> Policies, bool Truncated, bool Skipped)> ListAsync(
        DirectoryAccount admin, (Guid Id, string DistinguishedName) container, CancellationToken cancellationToken)
    {
        var search = new AdminEntrySearch(container.Id, false, AdminObjectFilter.Any, string.Empty, false, true, null,
            $"(objectClass={PasswordSettingsText.ObjectClass})", Read, PasswordPolicyOverview.MaxPolicies);
        var found = await objects.SearchInDomainAsync(admin, search, cancellationToken);
        var read = found.Entries.Select(entry => ToObject(entry, container.DistinguishedName)).OfType<PasswordSettingsObject>().ToList();
        var policies = read
            .DistinctBy(pso => pso.Id)
            .OrderBy(pso => pso.Precedence ?? int.MaxValue)
            .ThenBy(pso => pso.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        return (policies, found.More, read.Count < found.Entries.Count);
    }

    /// <summary>One PSO by objectGUID, as the admin reads it; null when it doesn't exist, can't be seen or isn't a PSO of this domain.</summary>
    public async Task<PasswordSettingsObject?> ReadAsync(DirectoryAccount admin, Guid id, CancellationToken cancellationToken)
    {
        if (await ContainerDnAsync(admin, cancellationToken) is not { } containerDn ||
            await objects.ReadInDomainAsync(admin, AdminTarget.FromGuid(id), Read, AdminObjects.MaxValues, cancellationToken) is not { } entry)
        {
            return null;
        }

        if (ToObject(entry, containerDn) is not { } pso || pso.Id != id)
        {
            return null;
        }

        Operations.AuditScope.AddTarget(pso.Id, null);
        return pso;
    }

    /// <summary>
    /// Who a PSO applies to, as the admin can see them (others by the name in the link), sorted by name; and whether that
    /// takes in a protected account or group, or something that couldn't be checked (counted as protected).
    /// </summary>
    public async Task<(IReadOnlyList<AdminObjectSummary> Listed, bool Protected)> AppliesToAsync(
        DirectoryAccount admin, PasswordSettingsObject pso, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(pso);
        var resolved = new Dictionary<Guid, AdminObjectSummary>();
        foreach (var chunk in pso.AppliesTo.Select(link => link.Id).OfType<Guid>().Distinct().Chunk(ResolveChunk))
        {
            foreach (var (id, summary) in await objects.ResolveAsync(admin, chunk, cancellationToken))
            {
                resolved[id] = summary;
            }
        }

        var listed = pso.AppliesTo
            .Select(link => link.Id is { } id && resolved.TryGetValue(id, out var summary)
                ? summary
                : new AdminObjectSummary(link.Id ?? Guid.Empty, AdminObjectKind.Other, link.Name, link.DistinguishedName, AdminDirectoryText.ContainerPath(link.DistinguishedName)))
            .OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(item => item.DistinguishedName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var isProtected = pso.AppliesToUnknown ||
                          pso.AppliesTo.Any(link => link.Id is not { } id || !resolved.TryGetValue(id, out var summary) || summary.IsProtected);
        return (listed, isProtected);
    }

    /// <summary>A PSO's page.</summary>
    public async Task<PasswordSettingsDetails> DetailsAsync(DirectoryAccount admin, PasswordSettingsObject pso, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(pso);
        var (listed, isProtected) = await AppliesToAsync(admin, pso, cancellationToken);
        var deletion = await objects.Directory.IsProtectedFromDeletionAsync(admin, pso.Id, cancellationToken);
        var allowed = ChangesAllowed;
        var note = !allowed ? "Changing password policies is turned off in the broker policy."
            : pso.Values is null ? "You can't read every setting of this policy, so it can't be changed here."
            : null;
        return new PasswordSettingsDetails(
            pso.Summary,
            pso.Entry.DistinguishedName,
            AdminObjectText.GeneralizedTime(pso.Entry.Text("whenCreated")),
            AdminObjectText.GeneralizedTime(pso.Entry.Text("whenChanged")),
            [.. listed.Take(PasswordSettingsDetails.MaxListed)],
            isProtected,
            deletion,
            allowed,
            note);
    }

    /// <summary>
    /// The refusal for a change while changes are turned off or the sign-in isn't recent; null when it may go ahead. The
    /// <c>PasswordPolicies</c> section is read strictly here: when it can't be used, no change is made.
    /// </summary>
    public BrokerResponse? CheckChange(BrokerRequest request, AdminSession admin, string action, string target)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (!policy.CurrentValue.AllowChanges)
        {
            return Refuse(request, admin, action, target, PasswordPolicyErrorCodes.ChangesDisabled,
                "Changing password policies is turned off in the broker policy.", "changes are turned off (PasswordPolicies:AllowChanges)");
        }

        return gate.HasRecentSignIn(admin) ? null : RefuseStale(request, admin, action, target);
    }

    /// <summary>
    /// The refusal when a change reaches protected accounts or the admin's own, which needs a recent sign-in whatever
    /// <see cref="AdminPolicy.RequireFreshSignIn"/> says; null when the sign-in is recent.
    /// </summary>
    public BrokerResponse? CheckFreshSignIn(BrokerRequest request, AdminSession admin, string action, string target)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return gate.HasStrictRecentSignIn(admin) ? null : RefuseStale(request, admin, action, target);
    }

    private BrokerResponse RefuseStale(BrokerRequest request, AdminSession admin, string action, string target) =>
        Refuse(request, admin, action, target, AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.",
            admin.Ticket.SignedInAt is { } signedIn
                ? $"signed in {signedIn:u}, longer ago than the policy allows for this action"
                : "the session's sign-in time is unknown, so it doesn't count as recent");

    /// <summary>The refusal when a change would write an attribute the broker policy hides or makes read-only; null when none does.</summary>
    public BrokerResponse? CheckAttributes(BrokerRequest request, AdminSession admin, string action, string target, IEnumerable<string> attributes)
    {
        var never = objects.Rules.NeverRead;
        var readOnly = gate.Policy.ReadOnly;
        return attributes.FirstOrDefault(name => never.Contains(name) || readOnly.Contains(name)) is { } blocked
            ? Refuse(request, admin, action, target, AdminErrorCodes.NotEditable,
                $"The broker policy hides {blocked} or makes it read-only, so SHIP doesn't change it.", $"{blocked} is hidden or read-only in the broker policy")
            : null;
    }

    /// <summary>
    /// The refusal when a change reaches protected accounts and the broker policy turns those off, or the sign-in isn't recent;
    /// null otherwise.
    /// </summary>
    public BrokerResponse? CheckProtected(BrokerRequest request, AdminSession admin, string action, PasswordSettingsObject pso, bool reachesProtected)
    {
        ArgumentNullException.ThrowIfNull(pso);
        if (!reachesProtected)
        {
            return null;
        }

        return !gate.Policy.AllowProtectedAccounts
            ? Refuse(request, admin, action, pso.Label, AdminErrorCodes.ProtectedAccount,
                "This policy applies to a protected account or group (such as Domain Admins), or to something SHIP couldn't check, and changes to protected accounts are turned off on this broker.",
                "it applies to a protected account or group, or to one SHIP couldn't check, and the policy doesn't allow changing those")
            : CheckFreshSignIn(request, admin, action, pso.Label);
    }

    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, string target, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, action, target, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    /// <summary>The response for a directory change that didn't go through, logged as a refusal.</summary>
    public BrokerResponse Failed(BrokerRequest request, AdminSession admin, string action, string target, AdminChangeOutcome outcome) => outcome switch
    {
        AdminChangeOutcome.NotFound => Refuse(request, admin, action, target, AdminErrorCodes.NotFound,
            "That password policy doesn't exist anymore, or you can't see it.", "it disappeared before the change"),
        AdminChangeOutcome.AccessDenied => Refuse(request, admin, action, target, AdminErrorCodes.AccessDenied, AccessDeniedMessage, "Active Directory denied access"),
        AdminChangeOutcome.Conflict => Refuse(request, admin, action, target, AdminErrorCodes.ChangedMeanwhile,
            "It changed since you opened it. Reload and try again.", "it changed meanwhile"),
        AdminChangeOutcome.ValueRejected => Refuse(request, admin, action, target, PasswordPolicyErrorCodes.InvalidSettings,
            "Active Directory refused these settings. Check them against its rules for password policies.", "Active Directory refused a value"),
        _ => Refuse(request, admin, action, target, BrokerErrorCodes.BrokerError,
            "The directory couldn't make the change. The broker's event log has the details.", "the directory reported an error"),
    };

    public const string AccessDeniedMessage =
        "Active Directory says you don't have permission to do that. By default only Domain Admins can create, change or delete password policies and choose who they apply to.";

    public void Created(AdminSession admin, string policy, int precedence, PasswordSettings settings)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogCreated(logger, admin.Account.SamAccountName, policy, precedence);
        Weakened(admin, policy, PasswordSettingsText.Weakened(null, settings));
    }

    public void Changed(AdminSession admin, PasswordSettingsObject pso, IEnumerable<string> attributes, PasswordSettings after)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(pso);
        var settings = string.Join(", ", attributes.Select(PasswordSettingsText.Describe));
        LogChanged(logger, admin.Account.SamAccountName, pso.Label, settings);
        if (pso.Settings is { } before)
        {
            Weakened(admin, pso.Label, PasswordSettingsText.Weakened(before, after));
        }
    }

    public void Deleted(AdminSession admin, PasswordSettingsObject pso)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(pso);
        LogDeleted(logger, admin.Account.SamAccountName, pso.Label);
    }

    public void AppliesToChanged(AdminSession admin, PasswordSettingsObject pso, bool added, IEnumerable<string> principals)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(pso);
        var names = string.Join(", ", principals);
        LogAppliesTo(logger, admin.Account.SamAccountName, added ? "applied" : "stopped applying", pso.Label, names);
    }

    private void Weakened(AdminSession admin, string policy, IReadOnlyList<string> weakened)
    {
        if (weakened.Count > 0)
        {
            LogWeakened(logger, admin.Account.SamAccountName, policy, string.Join(", ", weakened));
        }
    }

    private PasswordSettingsObject? ToObject(AdminEntry entry, string containerDn)
    {
        if (AdminObjects.Id(entry) is not { } id || !PasswordSettingsText.IsPasswordSettings(entry) ||
            !string.Equals(AdminDirectoryText.ParentDn(entry.DistinguishedName), containerDn, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var links = entry.Texts(PasswordSettingsText.AppliesTo).Select(AdminObjectText.ParseLink)
            .DistinctBy(link => link.Id?.ToString("D") ?? link.DistinguishedName.ToUpperInvariant())
            .ToList();
        var unknown = objects.Rules.NeverRead.Contains(PasswordSettingsText.AppliesTo) || entry.IsTruncated(PasswordSettingsText.AppliesTo);
        var name = entry.Text("name") is { Length: > 0 } text ? text : AdminObjectText.ParseLink(entry.DistinguishedName).Name;
        return new PasswordSettingsObject(entry, id, name, PasswordSettingsText.CleanDescription(entry.Text(PasswordSettingsText.Description)),
            PasswordSettingsText.PrecedenceOf(entry), PasswordSettingsText.FromPasswordSettings(entry), links, unknown);
    }

    [LoggerMessage(EventId = 7480, Level = LogLevel.Information, Message = "Admin {Admin} created the password policy {Policy} with precedence {Precedence}.")]
    private static partial void LogCreated(ILogger logger, string admin, string policy, int precedence);

    [LoggerMessage(EventId = 7481, Level = LogLevel.Information, Message = "Admin {Admin} changed the password policy {Policy}: {Settings}.")]
    private static partial void LogChanged(ILogger logger, string admin, string policy, string settings);

    [LoggerMessage(EventId = 7482, Level = LogLevel.Information, Message = "Admin {Admin} deleted the password policy {Policy}.")]
    private static partial void LogDeleted(ILogger logger, string admin, string policy);

    [LoggerMessage(EventId = 7483, Level = LogLevel.Information, Message = "Admin {Admin} {Action} the password policy {Policy} to {Principals}.")]
    private static partial void LogAppliesTo(ILogger logger, string admin, string action, string policy, string principals);

    [LoggerMessage(EventId = 7484, Level = LogLevel.Warning, Message = "Password policy {Action} refused for {Admin} on {Target}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string target, string reason);

    [LoggerMessage(EventId = 7485, Level = LogLevel.Warning, Message = "Admin {Admin} made the password policy {Policy} weaker: {Weakened}.")]
    private static partial void LogWeakened(ILogger logger, string admin, string policy, string weakened);
}
