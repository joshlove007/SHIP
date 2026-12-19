using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// <see cref="PasswordPolicyOperations.Create"/>: a new fine-grained password policy in the domain's Password Settings
/// Container, with every setting in one LDAP add as the admin (S4U), so Active Directory decides who may (by default only
/// Domain Admins). The values are checked against Active Directory's own rules first. It applies to nobody until the admin
/// adds users or groups.
/// </summary>
public sealed class PasswordPolicyCreateOperation(PasswordSettingsObjects policies) : IDirectoryWriteOperation
{
    private const string Action = "create";

    public string Name => PasswordPolicyOperations.Create;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasswordSettingsCreateRequest>(request, out var input) || input.Name is null || input.Values?.Settings is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await policies.Gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (policies.Objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        var name = input.Name;
        var label = new string([.. name.Take(PasswordSettingsCreateRequest.MaxNameLength).Select(c => char.IsControl(c) ? ' ' : c)]);
        if (policies.CheckChange(request, admin, Action, label) is { } refused)
        {
            return refused;
        }

        var problems = PasswordSettingsRules.CheckName(name).Concat(PasswordSettingsRules.Check(input.Values)).ToList();
        if (problems.Count > 0)
        {
            return policies.Refuse(request, admin, Action, label, PasswordPolicyErrorCodes.InvalidSettings, string.Join(" ", problems.Select(problem => problem.Value).Distinct()),
                "the settings break Active Directory's rules: " + string.Join(", ", problems.Select(problem => problem.Key).Distinct()));
        }

        var stored = PasswordSettingsText.Stored(input.Values);
        if (policies.CheckAttributes(request, admin, Action, label, stored.Where(pair => pair.Value is not null).Select(pair => pair.Key)) is { } blocked)
        {
            return blocked;
        }

        if (await policies.ContainerAsync(admin.Account, cancellationToken) is not { } container)
        {
            return policies.Refuse(request, admin, Action, label, PasswordPolicyErrorCodes.Unavailable, PasswordPolicyListOperation.UnreadableNote,
                "the Password Settings Container can't be read as the admin");
        }

        var entry = new AdminNewEntry(
            $"CN={RelativeDistinguishedName.EscapeValue(name)},{container.DistinguishedName}",
            PasswordSettingsText.ObjectClass,
            [.. stored.Where(pair => pair.Value is not null).Select(pair => new KeyValuePair<string, IReadOnlyList<string>>(pair.Key, [pair.Value!]))]);
        var result = await policies.Creation.AddAsync(admin.Account, entry, cancellationToken);
        switch (result.Outcome)
        {
            case AdminAddOutcome.Created:
                Operations.AuditScope.AddPrimaryTarget(result.Id, null);
                policies.Created(admin, label, input.Values.Precedence, input.Values.Settings);
                return BrokerResponse.Ok(request.Id, new PasswordSettingsCreated(result.Id, name));
            case AdminAddOutcome.AlreadyExists:
                return policies.Refuse(request, admin, Action, label, PasswordPolicyErrorCodes.NameTaken,
                    $"There's already a password policy called {name}. Choose another name.", "the name is taken");
            case AdminAddOutcome.AccessDenied:
                return policies.Refuse(request, admin, Action, label, AdminErrorCodes.AccessDenied, PasswordSettingsObjects.AccessDeniedMessage, "Active Directory denied access");
            case AdminAddOutcome.ParentNotFound:
                return policies.Refuse(request, admin, Action, label, PasswordPolicyErrorCodes.Unavailable, PasswordPolicyListOperation.UnreadableNote,
                    "the Password Settings Container is gone");
            case AdminAddOutcome.ValueRejected:
                return policies.Refuse(request, admin, Action, label, PasswordPolicyErrorCodes.InvalidSettings,
                    "Active Directory refused these settings. Check them against its rules for password policies.", "Active Directory refused a value");
            default:
                return policies.Refuse(request, admin, Action, label, BrokerErrorCodes.BrokerError,
                    "The directory couldn't create the policy. The broker's event log has the details.", "the directory reported an error");
        }
    }
}
