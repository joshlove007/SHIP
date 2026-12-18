using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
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

/// <summary>Sends each request to the operation with its name.</summary>
public sealed class BrokerOperationRouter : IBrokerRequestHandler
{
    private readonly Dictionary<string, IBrokerOperation> _operations;

    public BrokerOperationRouter(IEnumerable<IBrokerOperation> operations)
    {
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
        // A request without an operation name (it can arrive as JSON null) is just another unknown operation.
        return request.Operation is not null && _operations.TryGetValue(request.Operation, out var operation)
            ? operation.HandleAsync(request, cancellationToken)
            : Task.FromResult(BrokerResponse.Fail(request.Id, BrokerErrorCodes.UnknownOperation, $"This broker doesn't support '{request.Operation}'. Update the broker."));
    }
}

/// <summary>Helpers every operation uses.</summary>
public static class BrokerRequests
{
    public const int MaxPasswordLength = 512;

    public static BrokerResponse InvalidRequest(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidRequest, "The request was incomplete or malformed.");
    }

    /// <summary>Reads the payload as <typeparamref name="T"/>; false when it's missing or malformed.</summary>
    public static bool TryRead<T>(BrokerRequest request, [NotNullWhen(true)] out T? value)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(request);
        value = null;
        if (request.Payload is not { } payload)
        {
            return false;
        }

        try
        {
            value = payload.Deserialize<T>(ChannelProtocol.JsonOptions);
        }
        catch (JsonException)
        {
            return false;
        }

        return value is not null;
    }

    // Windows' password APIs and LDAP unicodePwd writes stop at a NUL, so "Good-1!\0rest" would quietly become "Good-1!".
    public static bool IsValidPassword(string? password) =>
        !string.IsNullOrEmpty(password) && password.Length <= MaxPasswordLength && !password.Contains('\0', StringComparison.Ordinal);
}