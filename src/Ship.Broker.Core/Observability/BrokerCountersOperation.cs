using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Observability;

/// <summary>
/// <see cref="ObservabilityOperations.Counters"/>: totals since the broker started, for the portal's <c>/metrics</c>. Only
/// counts, nothing about any account; only the paired portal can ask (like every operation).
/// </summary>
public sealed class BrokerCountersOperation(DeliveryCounters deliveries, AuditForwarder forwarder) : IBrokerOperation
{
    public string Name => ObservabilityOperations.Counters;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Task.FromResult(BrokerResponse.Ok(request.Id, new BrokerCounters(
            deliveries.MailSent, deliveries.MailFailed, deliveries.PushSent, deliveries.PushFailed, forwarder.Forwarded, forwarder.Dropped)));
    }
}
