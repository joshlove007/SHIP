using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// <see cref="FamilyOperations.Capabilities"/>: whether My family is offered to this session. Asked on every visit to Home,
/// so it answers "no" quietly (nothing logged) for everyone who isn't a parent, and only searches when parents may manage
/// their kids. The list itself (<see cref="FamilyMineOperation"/>) checks every kid in full.
/// </summary>
public sealed class FamilyCapabilitiesOperation(SessionResolver sessions, FamilyGate gate, FamilyKids kids) : IBrokerOperation
{
    public string Name => FamilyOperations.Capabilities;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input, cancellationToken) is not { } resolved)
        {
            return SessionResolver.InvalidSession(request);
        }

        // Another section's problem never breaks Home: an unusable Family section just means no My family.
        if (gate.PolicyOrNull is not { } current)
        {
            return BrokerResponse.Ok(request.Id, new FamilyCapabilities(false, false));
        }

        var enabled = current is { Enabled: true, ParentsCanManage: true } && kids.Directory.FamilyAvailable;
        if (!enabled || FamilyKids.InKidOus(resolved.Account.DistinguishedName, current))
        {
            return BrokerResponse.Ok(request.Id, new FamilyCapabilities(false, enabled));
        }

        var (found, _) = await kids.SearchAsync(current, resolved.Account, cancellationToken);
        var isParent = found.Any(kid => FamilyKids.IsParentOf(kid, resolved.Account) && FamilyKids.InKidOus(kid.Entry.DistinguishedName, current));
        return BrokerResponse.Ok(request.Id, new FamilyCapabilities(isParent, enabled));
    }
}
