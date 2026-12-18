using Microsoft.Extensions.Logging;
using Ship.Channel;

namespace Ship.Broker.Core.Operations;

/// <summary>Sends each request to the operation with its name, inside the request's <see cref="AuditScope"/>.</summary>
public sealed class BrokerOperationRouter : IBrokerRequestHandler
{
    private readonly Dictionary<string, IBrokerOperation> _operations;
    private readonly ILogger _logger;

    public BrokerOperationRouter(IEnumerable<IBrokerOperation> operations, ILogger<BrokerOperationRouter> logger)
    {
        ArgumentNullException.ThrowIfNull(logger);
        _logger = logger;
        _operations = new Dictionary<string, IBrokerOperation>(StringComparer.Ordinal);
        foreach (var operation in operations)
        {
            if (!_operations.TryAdd(operation.Name, operation))
            {
                throw new InvalidOperationException($"Two broker operations are named '{operation.Name}'.");
            }
        }
    }

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        // Refused for every operation alike, before anything else: the address only ever ends up in a notice, as text.
        if (!BrokerRequests.IsValidClientAddress(request.ClientAddress))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // A request without an operation name (it can arrive as JSON null) is just another unknown operation.
        if (request.Operation is null || !_operations.TryGetValue(request.Operation, out var operation))
        {
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.UnknownOperation, $"This broker doesn't support '{request.Operation}'. Update the broker.");
        }

        // Only a known operation's own name goes in the scope, never text the portal made up.
        using var scope = AuditScope.Begin(_logger, operation.Name);
        return await operation.HandleAsync(request, cancellationToken);
    }
}
