using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// <see cref="PasswordPolicyOperations.List"/>: the domain's password and lockout settings and every fine-grained password
/// policy, as the admin can read them. An admin who can't read the Password Settings Container (by default only Domain
/// Admins can) gets the domain's settings and a note.
/// </summary>
public sealed class PasswordPolicyListOperation(PasswordSettingsObjects policies) : IBrokerOperation
{
    public const string UnreadableNote =
        "You can't read the fine-grained password policies. By default only Domain Admins can, and the domain needs the Windows Server 2008 functional level or later.";

    public string Name => PasswordPolicyOperations.List;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var session))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await policies.Gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (policies.Objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        var domain = await policies.ReadDomainAsync(admin.Account, cancellationToken);
        if (await policies.ContainerAsync(admin.Account, cancellationToken) is not { } container)
        {
            return BrokerResponse.Ok(request.Id, new PasswordPolicyOverview(domain, [], false, false, UnreadableNote));
        }

        var (found, truncated, _) = await policies.ListAsync(admin.Account, container, cancellationToken);
        return BrokerResponse.Ok(request.Id, new PasswordPolicyOverview(domain, [.. found.Select(pso => pso.Summary)], truncated, policies.ChangesAllowed));
    }
}
