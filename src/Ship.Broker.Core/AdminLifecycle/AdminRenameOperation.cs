using System.Text;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// <see cref="AdminLifecycleOperations.Rename"/>, as the admin, like ADUC's rename dialog: the object's name in its DN (with a
/// modify DN), and for users their first, last and display names, pre-Windows 2000 name and sign-in name, checked for
/// uniqueness the way registration checks new names. Changed attributes are swapped exactly (the value read is removed as the
/// new one is added), so a change made meanwhile is refused instead of overwritten. Computers keep their pre-Windows 2000
/// and DNS names: renaming those here would break the computer's trust with the domain.
/// </summary>
public sealed class AdminRenameOperation(AdminLifecycleActions actions) : IDirectoryWriteOperation
{
    private const string Action = "rename";

    private static readonly string[] NameAttributes = ["givenName", "sn", "displayName", "sAMAccountName", "userPrincipalName"];

    public string Name => AdminLifecycleOperations.Rename;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminRenameRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target || input.Name is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var (first, gone) = await actions.ReadAsync(request, admin, target, Action, cancellationToken);
        if (first is null)
        {
            return gone!;
        }

        // Read again under the directory write lock (the router holds it for this whole request): two dialogs can't both pass
        // the check of what they saw and then write over each other.
        var (state, missing) = await actions.ReadAsync(request, admin, AdminTarget.FromGuid(first.Id), Action, cancellationToken);
        if (state is null)
        {
            return missing!;
        }

        var kind = state.Details.Summary.Kind;
        var dn = state.Entry.DistinguishedName;
        var rdnType = AdminLifecycleText.RdnType(dn);
        if (actions.Rule(admin, state, needsRecentSignIn: false) is { Code: AdminErrorCodes.ProtectedAccount } off)
        {
            return actions.Refuse(request, admin, Action, state, off.Code, off.Message, off.Reason);
        }

        if (!AdminLifecycleText.IsLifecycleKind(kind) || AdminLifecycleText.IsInSystemArea(dn) || rdnType is null ||
            !(rdnType.Equals("CN", StringComparison.OrdinalIgnoreCase) || rdnType.Equals("OU", StringComparison.OrdinalIgnoreCase)))
        {
            return actions.Refuse(request, admin, Action, state, AdminErrorCodes.WrongKind, "SHIP doesn't rename this kind of object.", "not something SHIP renames");
        }

        if (Unsupported(kind, input) is { } unsupported)
        {
            return kind is AdminObjectKind.Computer or AdminObjectKind.ServiceAccount && (input.SamAccountName ?? input.UserPrincipalName) is not null
                ? actions.Refuse(request, admin, Action, state, AdminErrorCodes.NotEditable,
                    "A computer keeps its pre-Windows 2000 name and DNS name here, because changing them in Active Directory alone breaks its trust with the domain. Rename the computer in Windows instead; it updates its account.",
                    "computers keep their sAMAccountName and DNS name")
                : actions.Refuse(request, admin, Action, state, BrokerErrorCodes.InvalidRequest, $"{AdminLifecycleText.KindPlural(kind)} have no {unsupported}.", $"{unsupported} doesn't apply");
        }

        var name = AdminLifecycleText.CommonName(input.Name);
        if (name is null)
        {
            return actions.Refuse(request, admin, Action, state, AdminErrorCodes.InvalidValue,
                $"The name needs 1 to {AdminLifecycleText.MaxCommonNameLength} characters.", "the new name doesn't fit");
        }

        var current = await actions.Objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(state.Id), actions.Objects.Rules.Without(NameAttributes), 1, cancellationToken);
        if (current is null)
        {
            return actions.Failed(request, admin, Action, state, AdminChangeOutcome.NotFound);
        }

        // What the admin saw: a name they left alone keeps what's there now; one someone else changed since is refused.
        var currentName = AdminObjectText.ParseLink(current.DistinguishedName).Name;
        if (input.Seen is { } seen)
        {
            if (seen.TryGetValue("name", out var seenName) && seenName is not null)
            {
                if (string.Equals(name, seenName, StringComparison.Ordinal))
                {
                    name = currentName;
                }
                else if (!string.Equals(seenName, currentName, StringComparison.Ordinal))
                {
                    return Changed();
                }
            }

            foreach (var (attribute, value) in Requested(input))
            {
                if (value is null || !seen.TryGetValue(attribute, out var seenValue) || actions.Objects.Rules.NeverRead.Contains(attribute))
                {
                    continue;
                }

                // A value set now must be the one shown. One cleared since must have been shown as nothing, or as the stand-in
                // shown for an unset one (a display name falls back to the username, a sign-in name to username@domain).
                if (current.Text(attribute) is { } now
                        ? !string.Equals(seenValue ?? string.Empty, now, StringComparison.Ordinal)
                        : !string.IsNullOrEmpty(seenValue) && !IsStandIn(attribute, seenValue, current))
                {
                    return Changed();
                }
            }
        }

        BrokerResponse Changed() => actions.Refuse(request, admin, Action, state, AdminErrorCodes.ChangedMeanwhile,
            "Someone changed its names since you opened this. Close it, reload and try again.", "the names changed since the dialog was opened");

        var suffixes = input.UserPrincipalName is null ? [] : await actions.Directory.UpnSuffixesAsync(cancellationToken);
        var (modifications, problem) = Plan(input, kind, current, actions.Objects.Rules.NeverRead, suffixes);
        if (problem is { } invalid)
        {
            return actions.Refuse(request, admin, Action, state, invalid.Code, invalid.Message, invalid.Reason);
        }

        var renames = !string.Equals(name, currentName, StringComparison.Ordinal);
        if (!renames && modifications.Count == 0)
        {
            return actions.Refuse(request, admin, Action, state, BrokerErrorCodes.InvalidRequest, "There's nothing to change.", "the names are the same");
        }

        var newSam = Added(modifications, "sAMAccountName");
        var newUpn = Added(modifications, "userPrincipalName");
        // Renaming an OU changes the DN of everything inside it, so what's inside follows the same rules as the OU.
        var inside = renames ? await actions.InsideRuleAsync(admin, state, cancellationToken) : new AdminLifecycleActions.InsideRule(null, false, false);
        if (inside.Refusal is { } insideRefused)
        {
            return actions.Refuse(request, admin, Action, state, insideRefused.Code, insideRefused.Message, insideRefused.Reason);
        }

        if (actions.Check(request, admin, state, Action, needsRecentSignIn: newSam is not null || newUpn is not null || inside.NeedsRecentSignIn) is { } refused)
        {
            return refused;
        }

        // Admin:Group names the group by its sAMAccountName or DN; changing that would lock every admin out of the console.
        if ((newSam is not null && kind == AdminObjectKind.Group && actions.NamesAdminGroup(state.Details.Summary.SamAccountName)) ||
            (renames && actions.MovesAdminGroup(state)))
        {
            return actions.Refuse(request, admin, Action, state, AdminErrorCodes.SelfAction,
                "The broker policy finds the admin group by this name, so renaming it would lock every admin out of the console. Change the admin group in Settings first.",
                "it would change the name Admin:Group uses");
        }

        if (renames && AppAccounts.IsAppOu(dn))
        {
            return actions.Refuse(request, admin, Action, state, AdminErrorCodes.WrongKind, AppAccounts.AppOuFixedMessage, "the app accounts OU keeps its name");
        }

        if (renames && AdminMoves.PutsAdminInAppOu(state, admin, $"{AdminLifecycleText.Rdn(rdnType, name)},{AdminLifecycleText.Parent(dn)}"))
        {
            return actions.Refuse(request, admin, Action, state, AdminErrorCodes.SelfAction,
                "Accounts in the SHIP Apps OU can't sign in to SHIP, so this name would lock you out. Choose another one.",
                "it would put the admin's own account in the app accounts OU");
        }

        if (newSam is not null && kind == AdminObjectKind.User && AdminSelfChanges.IsSelf(admin, state.Id, state.Details.Sid) &&
            AdminSelfChanges.NameRefusal(admin, newSam) is { } badName)
        {
            return actions.Refuse(request, admin, Action, state, badName.Code, badName.Message, badName.Reason);
        }

        if ((newSam is not null || newUpn is not null) &&
            await actions.Directory.IsNameTakenAsync(new AdminNameCheck(newSam, newUpn, state.Id), cancellationToken))
        {
            return actions.Refuse(request, admin, Action, state, AdminLifecycleErrorCodes.NameTaken,
                "Another account already uses that pre-Windows 2000 name or sign-in name. Choose another one.", "the new sAMAccountName or UPN is taken");
        }

        var changed = string.Join(", ", modifications.Select(modification => modification.Name));
        var label = AdminLifecycleActions.Label(state);
        var self = AdminSelfChanges.IsSelf(admin, state.Details.Summary.Kind, state.Id, state.Details.Sid);
        if (modifications.Count > 0)
        {
            AdminChangeOutcome outcome;
            try
            {
                outcome = await actions.Objects.Directory.ModifyAsync(admin.Account, state.Id, modifications, permissive: false, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                actions.Refused(admin, Action, label, "the directory call failed: " + ex.GetType().Name);
                throw;
            }

            if (outcome != AdminChangeOutcome.Done)
            {
                return actions.Failed(request, admin, Action, state, outcome);
            }

            if (self)
            {
                // The admin renamed their own account: acting as them from here on (S4U) needs the new names.
                admin = admin with { Account = admin.Account with { SamAccountName = newSam ?? admin.Account.SamAccountName, UserPrincipalName = newUpn ?? admin.Account.UserPrincipalName } };
            }
        }

        if (renames)
        {
            AdminChangeOutcome outcome;
            try
            {
                outcome = await actions.Directory.MoveAsync(admin.Account, state.Id, AdminLifecycleText.Rdn(rdnType, name), null,
                    modifications.Count > 0 ? CancellationToken.None : cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException && modifications.Count > 0)
            {
                actions.Partial(admin, Action, label, $"{changed} changed, but renaming it failed: {ex.GetType().Name}");
                return BrokerResponse.Fail(request.Id, AdminLifecycleErrorCodes.PartiallyApplied,
                    "The other names were changed, but the object's name wasn't. The broker's event log has the details.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                actions.Refused(admin, Action, label, "the directory call failed: " + ex.GetType().Name);
                throw;
            }

            if (outcome != AdminChangeOutcome.Done)
            {
                if (modifications.Count == 0)
                {
                    return actions.Failed(request, admin, Action, state, outcome);
                }

                var (_, message, reason) = AdminLifecycleActions.Describe(outcome);
                actions.Partial(admin, Action, label, $"{changed} changed, but the object's name didn't: {reason}");
                return BrokerResponse.Fail(request.Id, AdminLifecycleErrorCodes.PartiallyApplied,
                    $"The other names were changed, but the object's name wasn't. {message}");
            }
        }

        actions.Done(admin, Action, label, (renames ? $"named {name}" : "name kept") + (modifications.Count > 0 ? $", changed {changed}" : string.Empty));
        try
        {
            return await actions.Objects.ReadAsync(admin.Account, AdminTarget.FromGuid(state.Id), CancellationToken.None) is { } updated
                ? BrokerResponse.Ok(request.Id, updated.Details)
                : BrokerResponse.Ok(request.Id, state.Details);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // It's renamed; the portal reads it again itself.
            return BrokerResponse.Ok(request.Id, state.Details);
        }
    }

    private static (string Attribute, string? Value)[] Requested(AdminRenameRequest input) =>
    [
        ("displayName", input.DisplayName), ("givenName", input.GivenName), ("sn", input.Surname),
        ("sAMAccountName", input.SamAccountName), ("userPrincipalName", input.UserPrincipalName),
    ];

    /// <summary>
    /// Whether <paramref name="shown"/> is exactly what SHIP shows for this attribute while it's unset: the username for a
    /// display name, username@domain (the domain's DNS name) for a sign-in name.
    /// </summary>
    private static bool IsStandIn(string attribute, string shown, AdminEntry current) => (attribute, current.Text("sAMAccountName")) switch
    {
        ("displayName", { } sam) => string.Equals(shown, sam, StringComparison.Ordinal),
        ("userPrincipalName", { } sam) => RecycleBin.RecycleBinText.DnsName(DomainDn(current.DistinguishedName)) is { } domain &&
                                          string.Equals(shown, $"{sam}@{domain}", StringComparison.OrdinalIgnoreCase),
        _ => false,
    };

    private static string DomainDn(string distinguishedName) =>
        string.Join(",", Enumerable.Reverse(AdminDirectoryText.SplitRdns(distinguishedName)).TakeWhile(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).Reverse());

    /// <summary>The first name of a field the request sets that this kind of object doesn't have, or null.</summary>
    private static string? Unsupported(AdminObjectKind kind, AdminRenameRequest input)
    {
        var (people, groups) = (kind is AdminObjectKind.User or AdminObjectKind.Contact, kind is AdminObjectKind.User or AdminObjectKind.Group);
        return true switch
        {
            _ when input.SamAccountName is not null && !groups => "pre-Windows 2000 name",
            _ when input.UserPrincipalName is not null && kind != AdminObjectKind.User => "sign-in name",
            _ when input.GivenName is not null && !people => "first name",
            _ when input.Surname is not null && !people => "last name",
            _ when input.DisplayName is not null && kind is AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container => "display name",
            _ => null,
        };
    }

    /// <summary>The attribute swaps the request asks for (only those that change), or why one can't be made.</summary>
    private static (List<AdminModification> Modifications, (string Code, string Message, string Reason)? Problem) Plan(
        AdminRenameRequest input, AdminObjectKind kind, AdminEntry current, IReadOnlySet<string> neverRead, IReadOnlyList<string> suffixes)
    {
        var modifications = new List<AdminModification>();
        foreach (var (attribute, value, label) in new[]
                 {
                     ("givenName", input.GivenName, "first name"),
                     ("sn", input.Surname, "last name"),
                     ("displayName", input.DisplayName, "display name"),
                     ("sAMAccountName", input.SamAccountName, "pre-Windows 2000 name"),
                     ("userPrincipalName", input.UserPrincipalName, "sign-in name"),
                 })
        {
            if (value is null)
            {
                continue;
            }

            if (neverRead.Contains(attribute))
            {
                return ([], (AdminErrorCodes.NotEditable, $"The {label} is hidden by the broker policy, so it can't be changed here.", $"{attribute} is hidden"));
            }

            string? text;
            switch (attribute)
            {
                case "sAMAccountName":
                    text = AdminLifecycleText.SamAccountName(value, kind == AdminObjectKind.Group ? AdminLifecycleText.MaxGroupSamLength : AdminLifecycleText.MaxUserSamLength);
                    break;
                case "userPrincipalName":
                    text = AdminLifecycleText.UserPrincipalName(value, suffixes);
                    break;
                default:
                    text = AdminLifecycleText.TryOptionalName(value, attribute == "displayName" ? AdminLifecycleText.MaxDisplayNameLength : AdminLifecycleText.MaxGivenNameLength, out var optional)
                        ? optional
                        : null;
                    break;
            }

            if (text is null)
            {
                return ([], (AdminErrorCodes.InvalidValue, $"Check the {label}.", $"the new {attribute} doesn't fit"));
            }

            var old = current.Raw(attribute) is [var first, ..] ? first : null;
            if (old is not null && string.Equals(Encoding.UTF8.GetString(old), text, StringComparison.Ordinal))
            {
                continue;
            }

            modifications.Add(new AdminModification(attribute, old is null ? [] : [old], text.Length == 0 ? [] : [Encoding.UTF8.GetBytes(text)]));
        }

        return (modifications.Where(modification => modification.Remove.Count + modification.Add.Count > 0).ToList(), null);
    }

    private static string? Added(List<AdminModification> modifications, string attribute) =>
        modifications.FirstOrDefault(modification => modification.Name == attribute) is { Add: [var value] } ? Encoding.UTF8.GetString(value) : null;
}
