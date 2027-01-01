using Microsoft.Extensions.Logging;
using Ship.Channel;

namespace Ship.Broker.Core.Operations;

/// <summary>
/// Sends each request to the operation with its name, inside the request's <see cref="AuditScope"/>; after one that changes the
/// directory (<see cref="IDirectoryChangeOperation"/>), the directory feed's cached read is expired. One that changes the
/// directory (<see cref="IDirectoryWriteOperation"/>) runs while holding the <see cref="DirectoryWriteLock"/>, or is refused
/// as busy when another change holds it too long. An operation that throws is logged here (event 2006), while the scope still
/// names who acted and on what, and the exception goes on to the host, which answers with a generic error.
/// </summary>
public sealed partial class BrokerOperationRouter : IBrokerRequestHandler
{
    private readonly Dictionary<string, IBrokerOperation> _operations;
    private readonly DirectoryWriteLock _writes;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly DirectoryFeed.DirectoryFeed? _feed;

    public BrokerOperationRouter(
        IEnumerable<IBrokerOperation> operations, DirectoryWriteLock writes, TimeProvider time, ILogger<BrokerOperationRouter> logger,
        DirectoryFeed.DirectoryFeed? feed = null)
    {
        _feed = feed;
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(time);
        _writes = writes;
        _time = time;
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
        using var scope = AuditScope.Begin(_logger, operation.Name, request.ClientAddress);
        Sessions.ConfirmFlow.Begin(operation.Name);
        try
        {
            return await RunAsync(operation, request, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The object of a bulk action being worked on when it threw was dropped from the scope as the exception unwound.
            AuditScope.AddTargetsThrownWith(ex);
            LogFailed(_logger, ex, operation.Name, request.Id);
            BrokerRequestFailure.MarkLogged(ex);
            throw;
        }
    }

    private async Task<BrokerResponse> RunAsync(IBrokerOperation operation, BrokerRequest request, CancellationToken cancellationToken)
    {
        if (operation is not IDirectoryWriteOperation)
        {
            return await ChangeAsync(operation, request, cancellationToken);
        }

        // Never longer than the request has left, and checked again once held: a change that got the lock late would
        // otherwise still run after the portal stopped waiting and told the user it failed.
        using var held = await _writes.TryEnterAsync(request, _time, cancellationToken);
        if (held is null)
        {
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "SHIP is still making another change to the directory. Try again in a moment.");
        }

        return await ChangeAsync(operation, request, cancellationToken);
    }

    // Expired whatever came of it: a change that failed or was abandoned part way may still have committed.
    private async Task<BrokerResponse> ChangeAsync(IBrokerOperation operation, BrokerRequest request, CancellationToken cancellationToken)
    {
        try
        {
            return await operation.HandleAsync(request, cancellationToken);
        }
        finally
        {
            if (operation is IDirectoryChangeOperation)
            {
                _feed?.Expire();
            }
        }
    }

    // The same event the host writes for a request that failed, so the activity log finds it by who acted and on what.
    [LoggerMessage(EventId = 2006, Level = LogLevel.Error, Message = "{Operation} request {RequestId} failed.")]
    private static partial void LogFailed(ILogger logger, Exception exception, string operation, Guid requestId);
}