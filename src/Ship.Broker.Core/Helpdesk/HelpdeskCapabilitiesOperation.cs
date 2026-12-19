using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary><see cref="HelpdeskOperations.Capabilities"/>: whether this session may use the helpdesk. Others get a "no", not an error.</summary>
public sealed class HelpdeskCapabilitiesOperation(HelpdeskGate gate) : IBrokerOperation
{
    public string Name => HelpdeskOperations.Capabilities;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (access, session) = await gate.CheckAsync(input, Name, cancellationToken);
        if (access == HelpdeskAccess.InvalidSession)
        {
            return SessionResolver.InvalidSession(request);
        }

        var isHelpdesk = access == HelpdeskAccess.Helpdesk;
        return BrokerResponse.Ok(request.Id, new HelpdeskCapabilities(
            isHelpdesk,
            access is not (HelpdeskAccess.Disabled or HelpdeskAccess.DirectLdapRefused),
            isHelpdesk ? gate.RecentSignInUntil(session!.Ticket) : null,
            access == HelpdeskAccess.OutsideNetwork));
    }
}
