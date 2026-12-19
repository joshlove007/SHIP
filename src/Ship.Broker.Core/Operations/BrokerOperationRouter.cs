using Ship.Channel;

namespace Ship.Broker.Core.Operations;

/// <summary>
/// Sends each request to the operation with its name; one that changes the directory (<see cref="IDirectoryWriteOperation"/>)
/// runs while holding the <see cref="DirectoryWriteLock"/>, or is refused as busy when another change holds it too long.
/// </summary>
public sealed class BrokerOperationRouter : IBrokerRequestHandler
{
    private readonly Dictionary<string, IBrokerOperation> _operations;
    private readonly DirectoryWriteLock _writes;

    public BrokerOperationRouter(IEnumerable<IBrokerOperation> operations, DirectoryWriteLock writes)
    {
        _writes = writes;
        _operations = new Dictionary<string, IBrokerOperation>(StringComparer.Ordinal);
        foreach (var operation in operations)
        {
            if (!_operations.TryAdd(operation.Name, operation))
            {
                throw new InvalidOperationException($"Two broker operations are named '{operation.Name}'.");
            }
        }
    }

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        // Refused for every operation alike, before anything else: the address only ever ends up in a notice, as text.
        if (!BrokerRequests.IsValidClientAddress(request.ClientAddress))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        // A request without an operation name (it can arrive as JSON null) is just another unknown operation.
        if (request.Operation is null || !_operations.TryGetValue(request.Operation, out var operation))
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, BrokerErrorCodes.UnknownOperation, $"This broker doesn't support '{request.Operation}'. Update the broker."));
        }

        return operation is IDirectoryWriteOperation ? WriteAsync(operation, request, cancellationToken) : operation.HandleAsync(request, cancellationToken);
    }

    private async Task<BrokerResponse> WriteAsync(IBrokerOperation operation, BrokerRequest request, CancellationToken cancellationToken)
    {
        // At most half the request's lifetime (as the portal set it, so clock skew doesn't matter): a change that got the lock
        // late would otherwise still run after the portal stopped waiting and told the user it failed.
        using var held = await _writes.TryEnterAsync((request.ExpiresAt - request.IssuedAt) / 2, cancellationToken);
        if (held is null)
        {
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "SHIP is still making another change to the directory. Try again in a moment.");
        }

        return await operation.HandleAsync(request, cancellationToken);
    }
}
