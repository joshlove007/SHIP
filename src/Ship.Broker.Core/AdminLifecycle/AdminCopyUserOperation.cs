using System.Text;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// <see cref="AdminLifecycleOperations.CopyUser"/>: creates a user from the copy form, as the admin, the way ADUC's Copy does.
/// Everything is checked before anything is created: the names (and that nobody uses them, the way registration checks),
/// each copied attribute against the policy's list and the schema, each group and the container. The user is created
/// disabled, gets its password, and is then turned on (unless the admin keeps it disabled) and added to the groups. If the
/// password is refused, the new user is removed again.
/// </summary>
public sealed class AdminCopyUserOperation(AdminLifecycleActions actions, AdminUserCopies copies) : IBrokerOperation, IDisposable
{
    private const string Action = "copy user";
    private const long NormalAccount = 0x200;
    private const long AccountDisabled = 0x2;
    private const long DontExpirePassword = 0x10000;

    // The name check and the create mustn't interleave with another copy's.
    private readonly SemaphoreSlim _serial = new(1, 1);

    public string Name => AdminLifecycleOperations.CopyUser;

    public void Dispose() => _serial.Dispose();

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

        if (actions.Check(request, admin, source, Action, needsRecentSignIn: false) is { } refused)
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

        var (attributes, needsRecentSignIn, attributeProblem) = await PlanAttributesAsync(admin, input, names.Sam, cancellationToken);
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

            if (actions.Check(request, admin, group, Action, needsRecentSignIn: false) is { } groupRefused)
            {
                return groupRefused;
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

        if (needsRecentSignIn && !actions.Gate.HasRecentSignIn(admin))
        {
            var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
            return actions.Refuse(request, admin, Action, source, code, message, reason + " (a copied attribute needs it)");
        }

        var flags = NormalAccount | AccountDisabled | (input.PasswordNeverExpires ? DontExpirePassword : 0);
        var add = new List<AdminModification>
        {
            Value("objectClass", "user"),
            Value("sAMAccountName", names.Sam),
            Value("userPrincipalName", names.Upn),
            Value("displayName", names.DisplayName.Length > 0 ? names.DisplayName : names.Name),
            Value("userAccountControl", flags.ToString(System.Globalization.CultureInfo.InvariantCulture)),
        };
        add.AddRange(new[] { ("givenName", names.GivenName), ("initials", names.Initials), ("sn", names.Surname) }
            .Where(pair => pair.Item2.Length > 0).Select(pair => Value(pair.Item1, pair.Item2)));
        add.AddRange(attributes);

        var rdn = AdminLifecycleText.Rdn("CN", names.Name);
        var dn = $"{rdn},{container.Entry.DistinguishedName}";
        var label = $"{names.Sam} ({dn})";
        Guid id;
        await _serial.WaitAsync(cancellationToken);
        try
        {
            if (await actions.Directory.IsNameTakenAsync(new AdminNameCheck(names.Sam, names.Upn), cancellationToken))
            {
                return actions.Refuse(request, admin, Action, source, AdminLifecycleErrorCodes.NameTaken,
                    "Another account already uses that username or sign-in name. Choose another one.", $"{names.Sam} or {names.Upn} is taken");
            }

            AdminCreateResult created;
            try
            {
                created = await actions.Directory.CreateUserAsync(admin.Account, container.Entry.DistinguishedName, rdn, add, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                actions.Refused(admin, Action, label, $"creating it failed ({ex.GetType().Name}); if it exists now, it's disabled and has no password");
                throw;
            }

            if (created is not { Outcome: AdminChangeOutcome.Done, Id: { } newId })
            {
                var (code, message, reason) = AdminLifecycleActions.Describe(created.Outcome == AdminChangeOutcome.Done ? AdminChangeOutcome.Failed : created.Outcome);
                if (created.Outcome == AdminChangeOutcome.NameTaken)
                {
                    message = "Something in that OU already has that name, or another account uses that username or sign-in name. Choose another one.";
                }

                return actions.Refuse(request, admin, Action, label, code, message, reason);
            }

            id = newId;
        }
        finally
        {
            _serial.Release();
        }

        label = $"{names.Sam} ({id:D}, {dn})";
        // The user exists from here on: the rest runs to the end even if the portal gives up, and a refused password removes it.
        var password = await SetPasswordAsync(request, admin, id, label, input);
        if (password is not null)
        {
            return password;
        }

        string? warning = null;
        var enabled = false;
        if (!input.AccountDisabled)
        {
            var outcome = await actions.Directory.EnableAsync(admin.Account, id, CancellationToken.None);
            enabled = outcome == AdminChangeOutcome.Done;
            if (!enabled)
            {
                var reason = AdminLifecycleActions.Describe(outcome).Reason;
                actions.Partial(admin, Action, label, $"the user is still disabled: {reason}");
                warning = "The user was created but is still disabled, because turning the account on didn't work. Enable it on the user's page.";
            }
        }

        var member = Encoding.UTF8.GetBytes(dn);
        var outcomes = new List<AdminMembershipOutcome>();
        foreach (var group in groups)
        {
            var outcome = await actions.Objects.Directory.ModifyAsync(admin.Account, group.Id, [new AdminModification("member", [], [member])], permissive: true, CancellationToken.None);
            if (outcome == AdminChangeOutcome.Done)
            {
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, true));
                continue;
            }

            var (code, message, reason) = AdminLifecycleActions.Describe(outcome);
            actions.Partial(admin, Action, label, $"not added to {AdminLifecycleActions.Label(group)}: {reason}");
            outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, code, message));
        }

        actions.Done(admin, Action, AdminLifecycleActions.Label(source),
            $"created {label}, {(enabled ? "enabled" : "disabled")}, in {outcomes.Count(outcome => outcome.Done)} of {groups.Count} group(s), " +
            $"with {string.Join(", ", attributes.Select(attribute => attribute.Name).DefaultIfEmpty("no copied attributes"))}");
        return BrokerResponse.Ok(request.Id, new AdminUserCopyResult(id, names.Name, names.Sam, enabled, outcomes, warning));
    }

    /// <summary>Sets the first password; null when it worked. Otherwise the new user is removed again and this is the refusal.</summary>
    private async Task<BrokerResponse?> SetPasswordAsync(BrokerRequest request, AdminSession admin, Guid id, string label, AdminUserCopyRequest input)
    {
        AdminChangeOutcome outcome;
        try
        {
            outcome = await actions.Directory.SetInitialPasswordAsync(admin.Account, id, input.Password, input.MustChangePassword, CancellationToken.None);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await RemoveAsync(admin, id, label);
            actions.Refused(admin, Action, label, $"setting the password failed ({ex.GetType().Name}); the new user was removed unless event 7205 says otherwise");
            throw;
        }

        if (outcome == AdminChangeOutcome.Done)
        {
            return null;
        }

        await RemoveAsync(admin, id, label);
        var (code, message, reason) = AdminLifecycleActions.Describe(outcome);
        if (outcome == AdminChangeOutcome.PasswordRejected)
        {
            message = "The domain didn't accept that password. It may be too short or too simple, or contain part of the name. Nothing was created.";
        }

        return actions.Refuse(request, admin, Action, label, code, message, $"{reason}; the new user was removed unless event 7205 says otherwise");
    }

    private async Task RemoveAsync(AdminSession admin, Guid id, string label)
    {
        try
        {
            if (await actions.Directory.DeleteAsync(admin.Account, id, subtree: false, CancellationToken.None) is not (AdminChangeOutcome.Done or AdminChangeOutcome.NotFound))
            {
                actions.CleanupFailed(admin, null, label);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            actions.CleanupFailed(admin, ex, label);
        }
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

    /// <summary>The copied attributes as values to add, whether one of them needs a recent sign-in, or why they can't be used.</summary>
    private async Task<(List<AdminModification> Attributes, bool NeedsRecentSignIn, (string Code, string Message, string Reason)? Problem)> PlanAttributesAsync(
        AdminSession admin, AdminUserCopyRequest input, string sam, CancellationToken cancellationToken)
    {
        var copyable = await copies.CopyableAsync(admin.Account, actions.Policy, cancellationToken);
        var modifications = new List<AdminModification>();
        var needsRecentSignIn = false;
        foreach (var attribute in input.Attributes)
        {
            if (!copyable.TryGetValue(attribute.Name, out var definition))
            {
                return ([], false, (AdminErrorCodes.NotEditable, $"{attribute.Name} isn't copied here.", $"{attribute.Name} isn't an attribute copies take"));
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
                              await actions.Objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(linked), ["objectGUID"], 1, cancellationToken) is { } entry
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
                    return ([], false, (AdminErrorCodes.InvalidValue, $"{label}: {problem}", $"a value for {definition.Name} doesn't fit: {problem}"));
                }

                if (seen.Add(encoded))
                {
                    values.Add(Encoding.UTF8.GetBytes(encoded));
                }
            }

            if (definition.IsSingleValued && values.Count > 1)
            {
                var label = AdminLifecycleText.Label(definition.Name);
                return ([], false, (AdminErrorCodes.InvalidValue, $"{label}: it holds a single value.", $"more than one value for {definition.Name}"));
            }

            if (values.Count > 0)
            {
                modifications.Add(new AdminModification(definition.Name, [], values));
                needsRecentSignIn |= AdminAttributeRules.NeedRecentSignIn.Contains(definition.Name);
            }
        }

        return (modifications, needsRecentSignIn, null);
    }

    private static bool IsWellFormed(AdminUserCopyRequest input) =>
        BrokerRequests.IsValidPassword(input.Password) &&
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

    private static AdminModification Value(string name, string value) => new(name, [], [Encoding.UTF8.GetBytes(value)]);
}
