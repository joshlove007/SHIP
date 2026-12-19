using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.RecycleBin;

/// <summary><see cref="RecycleBinOperations.Status"/>: whether the AD Recycle Bin is on and how long deleted objects stay restorable, read as the admin.</summary>
public sealed class RecycleBinStatusOperation(RecycleBinActions actions) : IBrokerOperation
{
    public string Name => RecycleBinOperations.Status;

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

        var restoreAllowed = actions.Policy.AllowRestore;
        var state = await actions.Directory.ReadStateAsync(admin.Account, cancellationToken);
        return BrokerResponse.Ok(request.Id, new AdminRecycleBinStatus(state.Enabled, RecycleBinText.RestorableDays(state), RecycleBinText.DnsName(state.ForestRootDn), restoreAllowed));
    }
}
