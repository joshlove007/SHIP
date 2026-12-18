using Ship.Channel;

namespace Ship.Broker.Core.Operations;

/// <summary><see cref="BrokerOperations.Ping"/>: lets the portal check the broker is there, and read its clock.</summary>
public sealed class PingOperation(TimeProvider timeProvider) : IBrokerOperation
{
    public string Name => BrokerOperations.Ping;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(BrokerResponse.Ok(request.Id, new PingResult(timeProvider.GetUtcNow())));
}
