using Microsoft.Extensions.Logging;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// <see cref="AdminCreateOperations.Create"/>: creates a user, group, OU, contact or computer account as the admin (S4U), so
/// Active Directory's permissions decide where each admin may create what. Every name is checked first (format, then
/// uniqueness across the domain), the container, manager, members and groups are read as the admin by objectGUID, and a
/// template is checked again against the directory. Then <see cref="AdminObjectCreation"/> creates it the way Copy does:
/// a user disabled, then its password, then its final flags, deleted again if a step fails, and the groups last.
/// </summary>
public sealed partial class AdminCreateOperation(
    AdminObjectActions actions, AdminObjects objects, AdminTemplates templates, IAdminCreateDirectory directory, AdminObjectCreation creation,
    AdminGroupRoutes routes, AppAccountRegistrar appAccounts, AppAccountGuard appGuard, ILogger<AdminCreateOperation> logger)
    : IDirectoryWriteOperation
{
    public string Name => AdminCreateOperations.Create;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminCreateRequest>(request, out var input) || !Enum.IsDefined(input.Kind) ||
            AdminTarget.Parse(input.Parent) is not { ObjectGuid: { } parentId } ||
            Targets(input.MemberOf, AdminCreateRequest.MaxGroups) is not { } memberOfIds || Targets(input.Members, AdminCreateRequest.MaxMembers) is not { } memberIds ||
            (input.ManagedBy is not null && AdminTarget.Parse(input.ManagedBy) is not { ObjectGuid: not null }) ||
            (input.Kind == AdminNewObjectKind.User && (!BrokerRequests.IsValidPassword(input.User?.Password) || !AdminPasswordScreen.IsValidAccept(input.User?.AcceptPasswordProblems))) ||
            input.Template is { Length: > 64 })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var what = $"{Label(input.Kind)} {input.Name}";
        var (admin, refusal) = await actions.Gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (AdminCreateOperation.Unavailable(objects, directory, request, admin, input.Kind) is { } unavailable)
        {
            return unavailable;
        }

        BrokerResponse Refuse(string code, string message, string reason) => creation.Refuse(request, admin, what, code, message, reason);

        if (AdminNewObjects.Problems(input) is { Count: > 0 } invalid)
        {
            var fields = string.Join(", ", invalid);
            return Refuse(AdminCreateErrorCodes.InvalidFields, $"Check these fields: {fields}.", $"invalid fields: {fields}");
        }

        // Choosing someone's first password is a password reset in all but name, so it needs the same recent sign-in.
        if (input.Kind == AdminNewObjectKind.User && !actions.Gate.HasRecentSignIn(admin))
        {
            return Refuse(AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.", "creating a user sets a password and the sign-in isn't recent");
        }

        ResolvedTemplate? template = null;
        if (AdminNewObjects.Optional(input.Template) is { } templateName)
        {
            if (templates.Policy is not { } policy)
            {
                return Refuse(AdminCreateErrorCodes.TemplateUnusable, "Templates can't be used right now: their settings have a problem. Create it without one, or fix the Object templates settings.",
                    "the AdminTemplates settings can't be used");
            }

            if (policy.For(input.Kind).FirstOrDefault(item => string.Equals(item.Name.Trim(), templateName.Trim(), StringComparison.OrdinalIgnoreCase)) is not { } chosen)
            {
                return Refuse(AdminCreateErrorCodes.TemplateUnusable, "That template doesn't exist (anymore). Reload and choose another.", $"no {input.Kind} template called {templateName}");
            }

            template = await templates.ResolveAsync(admin.Account, chosen, log: true, cancellationToken);
            if (template.Problem is { } problem)
            {
                return Refuse(AdminCreateErrorCodes.TemplateUnusable, $"The template {chosen.Name} can't be used right now. {problem}", $"template {chosen.Name} can't be used");
            }
        }

        var parent = await objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(parentId), objects.Rules.Without(AdminCreateContainers.Attributes), AdminObjects.MaxValues, cancellationToken);
        if (parent is null || AdminObjects.Id(parent) is null)
        {
            return Refuse(AdminErrorCodes.NotFound, "That container doesn't exist, or you can't see it.", "the container wasn't found");
        }

        if (AdminCreateContainers.Problem(input.Kind, parent) is { } wrongPlace)
        {
            return Refuse(AdminCreateErrorCodes.WrongContainer, wrongPlace, $"{parent.DistinguishedName} can't hold it");
        }

        if (input.User is { } user && !(await directory.UpnSuffixesAsync(cancellationToken)).Contains(user.UpnSuffix, StringComparer.OrdinalIgnoreCase))
        {
            return Refuse(AdminCreateErrorCodes.InvalidFields, $"{user.UpnSuffix} isn't one of this forest's UPN suffixes. Choose one from the list.", "the UPN suffix isn't the forest's");
        }

        var action = $"create {what}";
        string? managedBy = null;
        if (input.ManagedBy is not null)
        {
            if (await objects.ReadAsync(admin.Account, AdminTarget.Parse(input.ManagedBy)!, cancellationToken) is not { } manager)
            {
                return Refuse(AdminErrorCodes.NotFound, "The manager you picked doesn't exist, or you can't see it.", "the manager wasn't found");
            }

            if (manager.Details.Summary.Kind is not (AdminObjectKind.User or AdminObjectKind.Group or AdminObjectKind.Contact))
            {
                return Refuse(AdminErrorCodes.WrongKind, "A manager is a user, group or contact.", "the manager isn't a user, group or contact");
            }

            managedBy = manager.Entry.DistinguishedName;
        }

        var members = new List<string>();
        foreach (var id in memberIds)
        {
            if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(id), cancellationToken) is not { } member)
            {
                return Refuse(AdminErrorCodes.NotFound, "One of the members doesn't exist, or you can't see it.", "a member wasn't found");
            }

            if (!AdminObjectText.IsPrincipal(member.Details.Summary.Kind) && !member.Details.ObjectClasses.Contains("foreignSecurityPrincipal", StringComparer.OrdinalIgnoreCase))
            {
                return actions.Refuse(request, admin, action, member, AdminErrorCodes.WrongKind,
                    $"{member.Details.Summary.Name} can't be a group member. Members are users, groups, computers and contacts.", "not something that can be a member");
            }

            if (await actions.CheckAsync(request, admin, member, $"{action} (add as a member)", needsRecentSignIn: false, ownAccountTab: false, cancellationToken) is { } refused)
            {
                return refused;
            }

            members.Add(member.Entry.DistinguishedName);
        }

        var groups = new List<AdminObjectState>();
        foreach (var id in memberOfIds.Concat(template?.Groups.Select(group => AdminObjects.Id(group)!.Value) ?? []).Distinct())
        {
            if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(id), cancellationToken) is not { } group)
            {
                return Refuse(AdminErrorCodes.NotFound, "One of the groups doesn't exist, or you can't see it.", "a group to join wasn't found");
            }

            if (group.Details.Summary.Kind != AdminObjectKind.Group)
            {
                return actions.Refuse(request, admin, action, group, AdminErrorCodes.WrongKind, $"{group.Details.Summary.Name} isn't a group.", "not a group");
            }

            if (await actions.CheckAsync(request, admin, group, $"{action} (join the group)", needsRecentSignIn: false, ownAccountTab: false, cancellationToken) is { } refused)
            {
                return refused;
            }

            if (!actions.Gate.HasStrictRecentSignIn(admin) && await routes.AddsAdminsAsync(admin, group, cancellationToken))
            {
                var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
                return actions.Refuse(request, admin, action, group, code, message, reason + " (adding to the admin group)");
            }

            groups.Add(group);
        }

        // "Connect an app" ends in a password that reads the directory, so each of its steps asks whatever the switch says.
        if (!actions.Gate.HasStrictRecentSignIn(admin) && await appGuard.MakesAppAccountAsync(
                input.Kind, input.Name, parent.DistinguishedName, groups.Select(group => group.Details.Summary.Id), cancellationToken))
        {
            return Refuse(AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.", "it makes an app account and the sign-in isn't recent");
        }

        if (input.User is { } newPassword && await creation.CheckPasswordAsync(request, admin, what,
                new PasswordOwner(newPassword.SamAccountName, newPassword.SamAccountName, newPassword.DisplayName, newPassword.GivenName, newPassword.Surname),
                newPassword.Password, "new user", newPassword.AcceptPasswordProblems, cancellationToken) is { } weak)
        {
            return weak;
        }

        var dn = AdminNewObjects.ChildDistinguishedName(input.Kind, input.Name, parent.DistinguishedName);
        var entry = AdminNewObjects.Entry(input, dn, template?.Values ?? [], managedBy, members);
        var container = AdminDirectoryText.ContainerPath(dn);

        var added = await creation.AddAsync(request, admin, input.Kind, entry, NameQuery(input, parent.DistinguishedName), what, input.Name, cancellationToken);
        if (added.Id is not { } created)
        {
            return added.Failure!;
        }

        // The object exists from here on, so these steps don't stop when the portal gives up.
        var start = input.User is { } newUser ? new AdminObjectCreation.UserStart(newUser.Password, AdminNewObjects.FinalUserFlags(newUser), newUser.MustChangePassword) : null;
        // A limited connection can't write permissions, so an OU is made unprotected there and the admin is told.
        var wantsProtection = input.Ou is { ProtectFromAccidentalDeletion: true };
        var protect = wantsProtection && !objects.IsLimited;
        var (failed, protectionUnverified) = await creation.FinishAsync(request, admin, created, dn, what, start, protect);
        if (failed is not null)
        {
            return failed;
        }

        var notes = Notes(input);
        if (wantsProtection && !protect)
        {
            notes.Add("This directory connection can't set permissions, so the OU isn't protected from accidental deletion.");
        }

        if (protectionUnverified)
        {
            notes.Add("SHIP protected the OU from accidental deletion, but couldn't read its permissions back to check it. Check its Security tab in ADUC (Everyone denied Delete and Delete subtree).");
        }
        string? parentProtection = null;
        if (protect)
        {
            (parentProtection, var note) = await ProtectThroughParentAsync(admin, parent, what);
            if (note is not null)
            {
                notes.Add(note);
            }
        }

        var details = new List<string>();
        if (template is not null)
        {
            details.Add($"from template {template.Template.Name}");
        }

        if (input.User is { Disabled: true })
        {
            details.Add("disabled");
        }

        if (protect)
        {
            details.Add($"protected from accidental deletion{(protectionUnverified ? " (written, not checked)" : string.Empty)}{parentProtection}");
        }

        var detailText = details.Count == 0 ? string.Empty : $" ({string.Join(", ", details)})";
        var kind = Label(input.Kind);
        var outcomes = await creation.JoinGroupsAsync(request, admin, created, dn, input.Name, groups);
        if (await creation.CheckAfterGroupsAsync(request, admin, created, dn, what, start) is { } undone)
        {
            return undone;
        }

        creation.Created(admin, kind, input.Name, created, container, detailText);
        // A group made with members already in it is never taken: they would stop being able to sign in.
        if (members.Count == 0 && !await RecordAppAccountsAsync(input, parent.DistinguishedName, created, what))
        {
            notes.Add("SHIP couldn't record this as holding app accounts, so accounts in it could sign in to SHIP. Delete it, check policy.json and the broker's event log, then try again.");
        }

        var summary = await creation.ReadCreatedAsync(admin, created) ?? new AdminObjectSummary(created, Kind(input.Kind), input.Name, dn, container);
        return BrokerResponse.Ok(request.Id, new AdminCreateResult(summary, outcomes, notes));
    }

    private async Task<bool> RecordAppAccountsAsync(AdminCreateRequest input, string parent, Guid created, string what)
    {
        try
        {
            return await appAccounts.RecordCreatedAsync(input.Kind, input.Name, parent, created, CancellationToken.None);
        }
#pragma warning disable CA1031 // The object is made, so a failure here is a note on the result, never "not created".
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogAppAccountsNotRecorded(logger, ex, what);
            return false;
        }
    }

    /// <summary>
    /// Active Directory lets "delete all child objects" on the parent delete an object whatever the object's own entries say,
    /// so ADUC also denies Everyone that on the parent. SHIP does the same, except on objects it never changes (the domain
    /// itself and system containers such as Users). The OU stays either way; the note says what's missing. Returns the
    /// detail for the audit event and the note for the admin.
    /// </summary>
    private async Task<(string Detail, string? Note)> ProtectThroughParentAsync(AdminSession admin, AdminEntry parent, string what)
    {
        var summary = AdminObjects.ToSummary(parent)!;
        var sid = AdminObjectText.SidText(parent.Bytes("objectSid"));
        if (AdminObjectText.IsCriticalObject(summary.Kind, parent.DistinguishedName, sid, summary.SamAccountName, parent.Number("userAccountControl"), DirectoryText.AccountAttributeText.IsCriticalSystemObject(parent.Text("isCriticalSystemObject"))))
        {
            return (", not through its parent",
                $"SHIP never changes {summary.Name} itself, so it didn't also deny deleting its children there, as ADUC does. Someone allowed to delete objects in {summary.Name} can still delete this OU; ticking the protection again in ADUC adds that.");
        }

        AdminChangeOutcome outcome;
        try
        {
            outcome = await directory.DenyChildDeletionAsync(admin.Account, summary.Id, CancellationToken.None);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogParentNotProtected(logger, ex, admin.Account.SamAccountName, what, summary.Name, "the directory call failed");
            outcome = AdminChangeOutcome.Failed;
        }

        if (outcome == AdminChangeOutcome.Done)
        {
            return (" (and through its parent)", null);
        }

        // Written but not read back is made, never reported as not done, but not confirmed either.
        if (outcome == AdminChangeOutcome.Unverified)
        {
            return (" (and through its parent, written but not checked)",
                $"SHIP also denied deleting children in {summary.Name}, as ADUC does, but couldn't read its permissions back to check it. Check its Security tab in ADUC (Everyone denied Delete all child objects).");
        }

        LogParentNotProtected(logger, null, admin.Account.SamAccountName, what, summary.Name, outcome.ToString());
        return (", not through its parent",
            $"The OU is protected, but SHIP couldn't also deny deleting children in {summary.Name}, as ADUC does ({(outcome == AdminChangeOutcome.AccessDenied ? "you can't change its permissions" : "the directory reported an error")}). Someone allowed to delete objects in {summary.Name} can still delete this OU.");
    }

    /// <summary>
    /// The refusal where objects can't be created (direct LDAP mode), or this kind can't: a limited connection (the Linux broker)
    /// doesn't make computer accounts. Null where it can.
    /// </summary>
    internal static BrokerResponse? Unavailable(AdminObjects objects, IAdminCreateDirectory directory, BrokerRequest request, AdminSession admin, AdminNewObjectKind kind) =>
        objects.Unavailable(request, admin) ??
        (!directory.IsAvailable ? BrokerResponse.Fail(request.Id, AdminErrorCodes.ObjectsUnavailable, AdminObjects.UnavailableMessage)
            : objects.IsLimited && kind == AdminNewObjectKind.Computer ? objects.NotOffered(request, admin)
            : null);

    /// <summary>The names to check for this request; only the ones its kind has.</summary>
    internal static AdminNameQuery NameQuery(AdminCreateRequest input, string parent) =>
        new(parent, input.Name, AdminNewObjects.SamAccountName(input), AdminNewObjects.UserPrincipalName(input), AdminNewObjects.Mail(input), input.Kind == AdminNewObjectKind.User);

    private static List<string> Notes(AdminCreateRequest input)
    {
        var notes = new List<string>();
        if (input.User is { Disabled: true })
        {
            notes.Add("The account is disabled. Enable it when the person should be able to sign in.");
        }

        if (input.Kind == AdminNewObjectKind.Computer)
        {
            notes.Add("Only members of groups allowed to join computers (and the people Active Directory lets) can join a computer to this account.");
        }

        return notes;
    }

    internal static string Label(AdminNewObjectKind kind) => kind switch
    {
        AdminNewObjectKind.User => "user",
        AdminNewObjectKind.Group => "group",
        AdminNewObjectKind.OrganizationalUnit => "OU",
        AdminNewObjectKind.Contact => "contact",
        AdminNewObjectKind.Computer => "computer",
        _ => "object",
    };

    private static AdminObjectKind Kind(AdminNewObjectKind kind) => kind switch
    {
        AdminNewObjectKind.User => AdminObjectKind.User,
        AdminNewObjectKind.Group => AdminObjectKind.Group,
        AdminNewObjectKind.OrganizationalUnit => AdminObjectKind.OrganizationalUnit,
        AdminNewObjectKind.Contact => AdminObjectKind.Contact,
        _ => AdminObjectKind.Computer,
    };

    /// <summary>objectGUIDs from the request, without repeats; null when one isn't an objectGUID or there are too many.</summary>
    private static List<Guid>? Targets(IReadOnlyList<string>? values, int max)
    {
        if (values is null)
        {
            return [];
        }

        if (values.Count > max)
        {
            return null;
        }

        var ids = new List<Guid>();
        foreach (var value in values)
        {
            if (AdminTarget.Parse(value) is not { ObjectGuid: { } id })
            {
                return null;
            }

            if (!ids.Contains(id))
            {
                ids.Add(id);
            }
        }

        return ids;
    }

    [LoggerMessage(EventId = 8061, Level = LogLevel.Warning, Message = "{What} was created, but couldn't be recorded as holding app accounts.")]
    private static partial void LogAppAccountsNotRecorded(ILogger logger, Exception exception, string what);

    [LoggerMessage(EventId = 7258, Level = LogLevel.Warning, Message = "Admin {Admin}: {What} is protected from accidental deletion, but Everyone wasn't denied deleting children of its parent {Parent}: {Reason}.")]
    private static partial void LogParentNotProtected(ILogger logger, Exception? exception, string admin, string what, string parent, string reason);
}
