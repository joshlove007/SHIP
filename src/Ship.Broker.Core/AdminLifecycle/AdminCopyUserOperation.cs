using System.Globalization;
using System.Text;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// <see cref="AdminLifecycleOperations.CopyUser"/>: creates a user from the copy form, as the admin, the way ADUC's Copy does.
/// Everything is checked before anything is created: the names, each copied attribute against the policy's list and the
/// schema, each group and the container. Like any new user it needs a recent sign-in, since it sets a password. Then
/// <see cref="AdminObjectCreation"/> creates it the way the New user wizard does: the names checked again (with the
/// broker's rights) and the user added disabled, then its password, then its final flags, removed again if a step fails,
/// and the groups last. Object templates don't apply: the user being copied is the template.
/// </summary>
public sealed class AdminCopyUserOperation(AdminLifecycleActions actions, AdminUserCopies copies, AdminObjectCreation creation, AdminGroupRoutes routes, AppAccountGuard appAccounts) : IDirectoryWriteOperation
{
    private const string Action = "copy user";

    public string Name => AdminLifecycleOperations.CopyUser;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminUserCopyRequest>(request, out var input) || AdminTarget.Parse(input.Source) is not { } sourceTarget ||
            AdminTarget.Parse(input.Container) is not { } containerTarget || !IsWellFormed(input) || Targets(input.Groups) is not { } groupTargets)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var (source, missing) = await actions.ReadAsync(request, admin, sourceTarget, Action, cancellationToken);
        if (source is null)
        {
            return missing!;
        }

        if (source.Details.Summary.Kind != AdminObjectKind.User)
        {
            return actions.Refuse(request, admin, Action, source, AdminErrorCodes.WrongKind, "Only users can be copied.", "not a user");
        }

        if (await actions.CheckAsync(request, admin, source, Action, needsRecentSignIn: false, cancellationToken) is { } refused)
        {
            return refused;
        }

        var suffixes = await actions.Directory.UpnSuffixesAsync(cancellationToken);
        var names = Names(input, suffixes, out var invalid);
        if (names is null)
        {
            return actions.Refuse(request, admin, Action, source, AdminErrorCodes.InvalidValue, $"Check these: {string.Join(", ", invalid)}.", $"invalid {string.Join(", ", invalid)}");
        }

        if (input.MustChangePassword && input.PasswordNeverExpires)
        {
            return actions.Refuse(request, admin, Action, source, AdminErrorCodes.MustChangeNotPossible,
                "A password that never expires can't be changed at next sign-in. Choose one of the two.", "must change and never expires both asked for");
        }

        var (attributes, attributeProblem) = await PlanAttributesAsync(admin, input, names.Sam, cancellationToken);
        if (attributeProblem is { } problem)
        {
            return actions.Refuse(request, admin, Action, source, problem.Code, problem.Message, problem.Reason);
        }

        var groups = new List<AdminObjectState>();
        foreach (var groupTarget in groupTargets)
        {
            var (group, gone) = await actions.ReadAsync(request, admin, groupTarget, Action, cancellationToken);
            if (group is null)
            {
                return gone!;
            }

            if (group.Details.Summary.Kind != AdminObjectKind.Group)
            {
                return actions.Refuse(request, admin, Action, group, AdminErrorCodes.WrongKind, $"{group.Details.Summary.Name} isn't a group.", "not a group");
            }

            if (await actions.CheckAsync(request, admin, group, Action, needsRecentSignIn: false, cancellationToken) is { } groupRefused)
            {
                return groupRefused;
            }

            if (!actions.Gate.HasStrictRecentSignIn(admin) && await routes.AddsAdminsAsync(admin, group, cancellationToken))
            {
                var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
                return actions.Refuse(request, admin, Action, group, code, message, reason + " (adding to the admin group)");
            }

            groups.Add(group);
        }

        var (container, noContainer) = await actions.ReadAsync(request, admin, containerTarget, Action, cancellationToken);
        if (container is null)
        {
            return noContainer!;
        }

        if (AdminLifecycleText.DestinationProblem(container) is { } badContainer)
        {
            return actions.Refuse(request, admin, Action, container, AdminErrorCodes.WrongKind, badContainer, "not a place for new users");
        }

        // Choosing someone's first password is a password reset in all but name, so it needs the same recent sign-in.
        if (!actions.Gate.HasRecentSignIn(admin))
        {
            var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
            return actions.Refuse(request, admin, Action, source, code, message, reason + " (a copy sets a password)");
        }

        if (!actions.Gate.HasStrictRecentSignIn(admin) && await appAccounts.MakesAppAccountAsync(
                AdminNewObjectKind.User, names.Name, container.Entry.DistinguishedName, groups.Select(group => group.Details.Summary.Id), cancellationToken))
        {
            var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
            return actions.Refuse(request, admin, Action, source, code, message, reason + " (the copy would be an app account)");
        }

        var what = $"user {names.Name}";
        var owner = new PasswordOwner(names.Sam, names.Sam, names.DisplayName.Length > 0 ? names.DisplayName : names.Name, names.GivenName, names.Surname);
        if (await creation.CheckPasswordAsync(request, admin, what, owner, input.Password, $"copy of {source.Details.Summary.SamAccountName ?? source.Details.Summary.Name}",
                input.AcceptPasswordProblems, cancellationToken) is { } weak)
        {
            return weak;
        }

        var values = new List<KeyValuePair<string, IReadOnlyList<string>>>();
        foreach (var (attribute, value) in new[]
        {
            ("sAMAccountName", names.Sam), ("userPrincipalName", names.Upn), ("displayName", names.DisplayName.Length > 0 ? names.DisplayName : names.Name),
            ("givenName", names.GivenName), ("initials", names.Initials), ("sn", names.Surname),
            ("userAccountControl", AdminNewObjects.NewUserFlags.ToString(CultureInfo.InvariantCulture)),
        })
        {
            if (value.Length > 0)
            {
                values.Add(new(attribute, [value]));
            }
        }

        values.AddRange(attributes.Select(attribute => new KeyValuePair<string, IReadOnlyList<string>>(attribute.Name, [.. attribute.Add.Select(Encoding.UTF8.GetString)])));
        var containerDn = container.Entry.DistinguishedName;
        var dn = $"{AdminLifecycleText.Rdn("CN", names.Name)},{containerDn}";
        var added = await creation.AddAsync(request, admin, AdminNewObjectKind.User, new AdminNewEntry(dn, "user", values),
            new AdminNameQuery(containerDn, names.Name, names.Sam, names.Upn, null, SignsIn: true), what, names.Name, cancellationToken);
        if (added.Id is not { } id)
        {
            return added.Failure!;
        }

        // The user exists from here on: the rest runs to the end even if the portal gives up, and a failed step removes it.
        var start = new AdminObjectCreation.UserStart(input.Password, AdminNewObjects.FinalUserFlags(input.AccountDisabled, input.PasswordNeverExpires), input.MustChangePassword);
        if ((await creation.FinishAsync(request, admin, id, dn, what, start, protect: false)).Failed is { } failed)
        {
            return failed;
        }

        var sourceLabel = AdminLifecycleActions.Label(source);
        var outcomes = await creation.JoinGroupsAsync(request, admin, id, dn, names.Name, groups);
        if (await creation.CheckAfterGroupsAsync(request, admin, id, dn, what, start) is { } undone)
        {
            return undone;
        }

        creation.Created(admin, "user", names.Name, id, AdminDirectoryText.ContainerPath(dn), $" (a copy of {sourceLabel}{(input.AccountDisabled ? ", disabled" : string.Empty)})");
        actions.Done(admin, Action, sourceLabel,
            $"created {names.Sam} ({id:D}, {dn}), {(input.AccountDisabled ? "disabled" : "enabled")}, in {outcomes.Count(outcome => outcome.Done)} of {groups.Count} group(s), " +
            $"with {string.Join(", ", attributes.Select(attribute => attribute.Name).DefaultIfEmpty("no copied attributes"))}");
        return BrokerResponse.Ok(request.Id, new AdminUserCopyResult(id, names.Name, names.Sam, !input.AccountDisabled, outcomes, null));
    }

    private sealed record NewNames(string Name, string GivenName, string Initials, string Surname, string DisplayName, string Sam, string Upn);

    private static NewNames? Names(AdminUserCopyRequest input, IReadOnlyList<string> suffixes, out List<string> invalid)
    {
        invalid = [];
        var name = AdminLifecycleText.CommonName(input.Name);
        if (name is null)
        {
            invalid.Add("full name");
        }

        if (!AdminLifecycleText.TryOptionalName(input.GivenName, AdminLifecycleText.MaxGivenNameLength, out var given))
        {
            invalid.Add("first name");
        }

        if (!AdminLifecycleText.TryOptionalName(input.Initials, AdminLifecycleText.MaxInitialsLength, out var initials))
        {
            invalid.Add("initials");
        }

        if (!AdminLifecycleText.TryOptionalName(input.Surname, AdminLifecycleText.MaxGivenNameLength, out var surname))
        {
            invalid.Add("last name");
        }

        if (!AdminLifecycleText.TryOptionalName(input.DisplayName, AdminLifecycleText.MaxDisplayNameLength, out var display))
        {
            invalid.Add("display name");
        }

        var sam = AdminLifecycleText.SamAccountName(input.SamAccountName, AdminLifecycleText.MaxUserSamLength);
        if (sam is null)
        {
            invalid.Add("pre-Windows 2000 name");
        }

        var upn = AdminLifecycleText.UserPrincipalName(input.UserPrincipalName, suffixes);
        if (upn is null)
        {
            invalid.Add("sign-in name");
        }

        return invalid.Count == 0 ? new NewNames(name!, given, initials, surname, display, sam!, upn!) : null;
    }

    /// <summary>The copied attributes as values to add, or why they can't be used.</summary>
    private async Task<(List<AdminModification> Attributes, (string Code, string Message, string Reason)? Problem)> PlanAttributesAsync(
        AdminSession admin, AdminUserCopyRequest input, string sam, CancellationToken cancellationToken)
    {
        var copyable = await copies.CopyableAsync(admin.Account, actions.Policy, cancellationToken);
        var modifications = new List<AdminModification>();
        foreach (var attribute in input.Attributes)
        {
            if (!copyable.TryGetValue(attribute.Name, out var definition))
            {
                return ([], (AdminErrorCodes.NotEditable, $"{attribute.Name} isn't copied here.", $"{attribute.Name} isn't an attribute copies take"));
            }

            var isLink = AdminAttributeRules.SyntaxOf(definition) == AdminAttributeSyntax.DistinguishedName;
            var values = new List<byte[]>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var text in attribute.Values)
            {
                string? encoded;
                string? problem = null;
                if (isLink)
                {
                    encoded = Guid.TryParseExact(text.Trim(), "D", out var linked) && linked != Guid.Empty &&
                              await actions.Objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(linked), ["objectGUID"], 1, cancellationToken) is { } entry
                        ? entry.DistinguishedName
                        : null;
                    problem = encoded is null ? "That object doesn't exist, or you can't see it." : null;
                }
                else
                {
                    encoded = AdminAttributeSheets.EncodeValue(definition, text.Replace(AdminLifecycleText.UsernamePlaceholder, sam, StringComparison.OrdinalIgnoreCase), out problem);
                }

                if (encoded is null)
                {
                    var label = AdminLifecycleText.Label(definition.Name);
                    return ([], (AdminErrorCodes.InvalidValue, $"{label}: {problem}", $"a value for {definition.Name} doesn't fit: {problem}"));
                }

                if (seen.Add(encoded))
                {
                    values.Add(Encoding.UTF8.GetBytes(encoded));
                }
            }

            if (definition.IsSingleValued && values.Count > 1)
            {
                var label = AdminLifecycleText.Label(definition.Name);
                return ([], (AdminErrorCodes.InvalidValue, $"{label}: it holds a single value.", $"more than one value for {definition.Name}"));
            }

            if (values.Count > 0)
            {
                modifications.Add(new AdminModification(definition.Name, [], values));
            }
        }

        return (modifications, null);
    }

    private static bool IsWellFormed(AdminUserCopyRequest input) =>
        BrokerRequests.IsValidPassword(input.Password) && AdminPasswordScreen.IsValidAccept(input.AcceptPasswordProblems) &&
        input.Attributes is { Count: <= AdminUserCopyRequest.MaxAttributes } attributes &&
        attributes.All(attribute => attribute is { Name: { Length: > 0 and <= 128 }, Values: { Count: <= AdminUserCopyRequest.MaxValuesPerAttribute } values } &&
            values.All(value => value is { Length: <= AdminUserCopyRequest.MaxValueLength } && !value.Contains('\0', StringComparison.Ordinal))) &&
        attributes.Select(attribute => attribute.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() == attributes.Count &&
        input.Groups is { Count: <= AdminUserCopyRequest.MaxGroups };

    private static List<AdminTarget>? Targets(IReadOnlyList<string> values)
    {
        var targets = new List<AdminTarget>();
        foreach (var value in values)
        {
            if (AdminTarget.Parse(value) is not { } target)
            {
                return null;
            }

            if (!targets.Contains(target))
            {
                targets.Add(target);
            }
        }

        return targets;
    }

}
