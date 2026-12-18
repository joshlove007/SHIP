using Ship.Channel;

namespace Ship.Broker.Core.Operations;

/// <summary>One thing the broker can do for the portal, identified by <see cref="Name"/>.</summary>
/// <remarks>
/// Every operation checks the requester's proof itself (a password, a session ticket, a one-time code). Nothing the
/// portal says about who the user is may be trusted on its own. Register new operations in
/// <see cref="BrokerCoreServiceCollectionExtensions.AddShipBrokerCore"/>.
/// </remarks>
public interface IBrokerOperation
{
    string Name { get; }

    Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken);
}
