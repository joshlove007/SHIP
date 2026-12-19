using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.History;

/// <summary><see cref="AdminHistoryOperations.Activity"/>: one page of SHIP's own events, newest first. Audited (7500).</summary>
public sealed class ActivitySearchOperation(ActivityRunner runner) : IBrokerOperation
{
    public string Name => AdminHistoryOperations.Activity;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) => runner.HandleAsync(request, export: false, cancellationToken);
}
