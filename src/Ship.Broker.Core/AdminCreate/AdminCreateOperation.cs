using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// <see cref="AdminCreateOperations.Create"/>: creates a user, group, OU, contact or computer account as the admin (S4U), so
/// Active Directory's permissions decide where each admin may create what. Every name is checked first (format, then
/// uniqueness across the domain), the container, manager, members and groups are read as the admin by objectGUID, and a
/// template is checked again against the directory. A user is created disabled, gets its password, and only then its final
/// flags; if any step after the add fails, the object is deleted again rather than left half made. Joining groups comes last
/// and is reported group by group, like the Member of tab.
/// </summary>
public sealed partial class AdminCreateOperation(
    AdminObjectActions actions, AdminObjects objects, AdminTemplates templates, IAdminCreateDirectory directory, ILogger<AdminCreateOperation> logger)
    : IBrokerOperation, IDisposable
{
    private const string FailedMessage = "The directory couldn't create it. The broker's event log has the details.";

    // One creation at a time: the uniqueness check and the add must not interleave.
    private readonly SemaphoreSlim _serial = new(1, 1);

    public string Name => AdminCreateOperations.Create;

    public void Dispose() => _serial.Dispose();

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminCreateRequest>(request, out var input) || !Enum.IsDefined(input.Kind) ||
            AdminTarget.Parse(input.Parent) is not { ObjectGuid: { } parentId } ||
            Targets(input.MemberOf, AdminCreateRequest.MaxGroups) is not { } memberOfIds || Targets(input.Members, AdminCreateRequest.MaxMembers) is not { } memberIds ||
            (input.ManagedBy is not null && AdminTarget.Parse(input.ManagedBy) is not { ObjectGuid: not null }) ||
            (input.Kind == AdminNewObjectKind.User && !BrokerRequests.IsValidPassword(input.User?.Password)) ||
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

        if (AdminCreateOperation.Unavailable(objects, directory, request, admin) is { } unavailable)
        {
            return unavailable;
        }

        BrokerResponse Refuse(string code, string message, string reason)
        {
            LogRefused(logger, admin.Account.SamAccountName, what, reason);
            return BrokerResponse.Fail(request.Id, code, message);
        }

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

        var parent = await objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(parentId), objects.Rules.Without(AdminCreateContainers.Attributes), AdminObjects.MaxValues, cancellationToken);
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

            if (actions.Check(request, admin, member, $"{action} (add as a member)", needsRecentSignIn: false) is { } refused)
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

            if (actions.Check(request, admin, group, $"{action} (join the group)", needsRecentSignIn: false) is { } refused)
            {
                return refused;
            }

            groups.Add(group);
        }

        var dn = AdminNewObjects.ChildDistinguishedName(input.Kind, input.Name, parent.DistinguishedName);
        var entry = AdminNewObjects.Entry(input, dn, template?.Values ?? [], managedBy, members);
        var container = AdminDirectoryText.ContainerPath(dn);

        await _serial.WaitAsync(cancellationToken);
        Guid created;
        try
        {
            var clashes = await directory.FindNameClashesAsync(NameQuery(input, parent.DistinguishedName), cancellationToken);
            if (clashes.Count > 0)
            {
                var taken = string.Join(" ", clashes.Order().Select(field => AdminNameCheckOperation.Message(input.Kind, field)));
                return Refuse(AdminCreateErrorCodes.NameTaken, taken, $"names already in use: {string.Join(", ", clashes.Order())}");
            }

            AdminAddResult added;
            try
            {
                added = await directory.AddAsync(admin.Account, entry, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The add may have reached the directory even though no answer came back; nothing marks it as this one, so
                // it's left for the admin to look at rather than deleted on a guess.
                LogAddFailed(logger, ex, admin.Account.SamAccountName, what, container);
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError,
                    $"SHIP didn't get a clear answer from the directory. Check whether {input.Name} was created in {container} before trying again.");
            }

            switch (added.Outcome)
            {
                case AdminAddOutcome.Created when added.Id is { } id:
                    created = id;
                    break;
                case AdminAddOutcome.Created:
                    LogLeftBehind(logger, null, admin.Account.SamAccountName, dn);
                    return BrokerResponse.Fail(request.Id, AdminCreateErrorCodes.LeftBehind,
                        $"{input.Name} was created in {container}, but SHIP couldn't read it back to finish it. Check it, or delete it in ADUC.");
                case AdminAddOutcome.AlreadyExists:
                    return Refuse(AdminCreateErrorCodes.NameTaken, "Something with one of these names was created meanwhile. Choose other names.", "Active Directory says a name is already in use");
                case AdminAddOutcome.AccessDenied:
                    return Refuse(AdminErrorCodes.AccessDenied, "Active Directory says you don't have permission to create that here.", "Active Directory denied access");
                case AdminAddOutcome.ParentNotFound:
                    return Refuse(AdminErrorCodes.NotFound, "That container doesn't exist anymore.", "the container disappeared");
                case AdminAddOutcome.ValueRejected:
                    return Refuse(AdminErrorCodes.ValueRejected, "Active Directory refused one of the values. Check the names and try again.", "Active Directory refused a value");
                default:
                    return Refuse(BrokerErrorCodes.BrokerError, FailedMessage, "the directory reported an error");
            }
        }
        finally
        {
            _serial.Release();
        }

        // The object exists from here on, so these steps don't stop when the portal gives up.
        if (await FinishAsync(request, admin, input, created, dn, what) is { } failed)
        {
            return failed;
        }

        var notes = Notes(input);
        string? parentProtection = null;
        if (input.Ou is { ProtectFromAccidentalDeletion: true })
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

        if (input.Ou is { ProtectFromAccidentalDeletion: true })
        {
            details.Add($"protected from accidental deletion{parentProtection}");
        }

        var detailText = details.Count == 0 ? string.Empty : $" ({string.Join(", ", details)})";
        var kind = Label(input.Kind);
        LogCreated(logger, admin.Account.SamAccountName, kind, input.Name, created, container, detailText);

        var outcomes = new List<AdminMembershipOutcome>();
        var memberDn = new[] { System.Text.Encoding.UTF8.GetBytes(dn) };
        foreach (var group in groups)
        {
            var join = $"add to group ({input.Name})";
            var outcome = await actions.ApplyAsync(admin, join, group,
                () => objects.Directory.ModifyAsync(admin.Account, group.Id, [new AdminModification("member", [], memberDn)], permissive: true, CancellationToken.None));
            if (outcome == AdminChangeOutcome.Done)
            {
                actions.Done(admin, join, group);
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, true));
            }
            else
            {
                var refused = actions.Failed(request, admin, join, group, outcome);
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, refused.ErrorCode, refused.ErrorMessage));
            }
        }

        var summary = await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(created), CancellationToken.None) is { } state
            ? state.Details.Summary
            : new AdminObjectSummary(created, Kind(input.Kind), input.Name, dn, container);
        return BrokerResponse.Ok(request.Id, new AdminCreateResult(summary, outcomes, notes));
    }

    /// <summary>
    /// The steps after the add: a user's password and final flags, an OU's protection. Null when they all worked; otherwise
    /// the object is deleted again and the response says why.
    /// </summary>
    private async Task<BrokerResponse?> FinishAsync(BrokerRequest request, AdminSession admin, AdminCreateRequest input, Guid id, string dn, string what)
    {
        var name = admin.Account.SamAccountName;
        try
        {
            AdminChangeOutcome outcome;
            string step;
            if (input.User is { } user)
            {
                step = "setting the password";
                outcome = await directory.SetPasswordAsync(admin.Account, id, user.Password, CancellationToken.None);
                if (outcome == AdminChangeOutcome.PasswordRejected)
                {
                    LogPasswordRejected(logger, name, what);
                    return await UndoAsync(request, admin, id, dn, AdminErrorCodes.PasswordRejected,
                        "The domain didn't accept that password, so the user wasn't created. Make it longer or more complex, or generate one.");
                }

                if (outcome == AdminChangeOutcome.Done)
                {
                    step = "setting the account options";
                    var flags = AdminNewObjects.FinalUserFlags(user);
                    outcome = await directory.FinishUserAsync(admin.Account, id, AdminNewObjects.NewUserFlags, flags, user.MustChangePassword, CancellationToken.None);
                }
            }
            else if (input.Ou is { ProtectFromAccidentalDeletion: true })
            {
                step = "protecting it from accidental deletion";
                outcome = await directory.ProtectFromDeletionAsync(admin.Account, id, CancellationToken.None);
            }
            else
            {
                return null;
            }

            if (outcome == AdminChangeOutcome.Done)
            {
                return null;
            }

            LogFinishFailed(logger, null, name, what, $"{step} failed ({outcome})");
            return await UndoAsync(request, admin, id, dn, outcome == AdminChangeOutcome.AccessDenied ? AdminErrorCodes.AccessDenied : BrokerErrorCodes.BrokerError,
                outcome == AdminChangeOutcome.AccessDenied
                    ? $"Active Directory didn't let you finish it ({step}), so it was removed again."
                    : $"Something went wrong while {step}, so it was removed again. The broker's event log has the details.");
        }
        catch (Exception ex)
        {
            LogFinishFailed(logger, ex, name, what, "a step after creating it failed");
            return await UndoAsync(request, admin, id, dn, BrokerErrorCodes.BrokerError, "Something went wrong after it was created, so it was removed again. The broker's event log has the details.");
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
        if (AdminObjectText.IsCriticalObject(summary.Kind, parent.DistinguishedName, sid, summary.SamAccountName, parent.Number("userAccountControl"), parent.Flag("isCriticalSystemObject")))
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

        LogParentNotProtected(logger, null, admin.Account.SamAccountName, what, summary.Name, outcome.ToString());
        return (", not through its parent",
            $"The OU is protected, but SHIP couldn't also deny deleting children in {summary.Name}, as ADUC does ({(outcome == AdminChangeOutcome.AccessDenied ? "you can't change its permissions" : "the directory reported an error")}). Someone allowed to delete objects in {summary.Name} can still delete this OU.");
    }

    private async Task<BrokerResponse> UndoAsync(BrokerRequest request, AdminSession admin, Guid id, string dn, string code, string message)
    {
        try
        {
            if (await directory.DeleteAsync(admin.Account, id, CancellationToken.None) is AdminChangeOutcome.Done or AdminChangeOutcome.NotFound)
            {
                return BrokerResponse.Fail(request.Id, code, message);
            }
        }
        catch (Exception ex)
        {
            LogLeftBehind(logger, ex, admin.Account.SamAccountName, dn);
            return BrokerResponse.Fail(request.Id, AdminCreateErrorCodes.LeftBehind, LeftBehindMessage(dn));
        }

        LogLeftBehind(logger, null, admin.Account.SamAccountName, dn);
        return BrokerResponse.Fail(request.Id, AdminCreateErrorCodes.LeftBehind, LeftBehindMessage(dn));
    }

    /// <summary>The refusal where objects can't be created (direct LDAP mode); null where they can.</summary>
    internal static BrokerResponse? Unavailable(AdminObjects objects, IAdminCreateDirectory directory, BrokerRequest request, AdminSession admin) =>
        objects.Unavailable(request, admin) ??
        (directory.IsAvailable ? null : BrokerResponse.Fail(request.Id, AdminErrorCodes.ObjectsUnavailable, AdminObjects.UnavailableMessage));

    private static string LeftBehindMessage(string dn) =>
        $"It was created but couldn't be finished, and SHIP couldn't remove it again. Delete {dn} in ADUC, then try again.";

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

    [LoggerMessage(EventId = 7250, Level = LogLevel.Information, Message = "Admin {Admin} created {Kind} {Name} ({Id}) in {Container}{Details}.")]
    private static partial void LogCreated(ILogger logger, string admin, string kind, string name, Guid id, string container, string details);

    [LoggerMessage(EventId = 7251, Level = LogLevel.Warning, Message = "Admin {Admin}: creating {What} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string what, string reason);

    [LoggerMessage(EventId = 7253, Level = LogLevel.Warning, Message = "Admin {Admin}: creating {What} refused: the domain rejected the password. It was removed again.")]
    private static partial void LogPasswordRejected(ILogger logger, string admin, string what);

    [LoggerMessage(EventId = 7254, Level = LogLevel.Error, Message = "Admin {Admin}: creating {What} failed after it was created ({Reason}); removing it.")]
    private static partial void LogFinishFailed(ILogger logger, Exception? exception, string admin, string what, string reason);

    [LoggerMessage(EventId = 7255, Level = LogLevel.Critical, Message = "Admin {Admin}: {DistinguishedName} was created but couldn't be finished or removed. Delete it by hand.")]
    private static partial void LogLeftBehind(ILogger logger, Exception? exception, string admin, string distinguishedName);

    [LoggerMessage(EventId = 7258, Level = LogLevel.Warning, Message = "Admin {Admin}: {What} is protected from accidental deletion, but Everyone wasn't denied deleting children of its parent {Parent}: {Reason}.")]
    private static partial void LogParentNotProtected(ILogger logger, Exception? exception, string admin, string what, string parent, string reason);

    [LoggerMessage(EventId = 7257, Level = LogLevel.Error, Message = "Admin {Admin}: creating {What} in {Container} got no clear answer from the directory; it may or may not exist.")]
    private static partial void LogAddFailed(ILogger logger, Exception exception, string admin, string what, string container);
}
