using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary><see cref="AdminLifecycleOperations.UpnSuffixes"/>: the suffixes a sign-in name can end with, for the copy and rename forms.</summary>
public sealed class AdminUpnSuffixesOperation(AdminLifecycleActions actions) : IBrokerOperation
{
    public string Name => AdminLifecycleOperations.UpnSuffixes;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var session))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        return BrokerResponse.Ok(request.Id, new AdminUpnSuffixes([.. await actions.Directory.UpnSuffixesAsync(cancellationToken)]));
    }
}
