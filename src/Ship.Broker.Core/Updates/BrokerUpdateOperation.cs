using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Updates;

/// <summary>
/// <see cref="BrokerUpdateOperations.Update"/>: an admin, allowed from where they are, who proved who they are within
/// <c>ProtectedActionMaxSignInAge</c> whatever "Confirm it's you" is set to (the same rule as weakening that setting), asks for
/// one version. Everything else is the broker's decision.
/// </summary>
public sealed partial class BrokerUpdateOperation(AdminGate gate, BrokerUpdates updates, ILogger<BrokerUpdateOperation> logger) : IBrokerOperation
{
    public string Name => BrokerUpdateOperations.Update;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!BrokerRequests.TryRead<BrokerUpdateRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (!gate.HasProofNow(admin))
        {
            LogStaleProof(logger, admin.Account.SamAccountName);
            return BrokerResponse.Fail(request.Id, BrokerUpdateErrorCodes.ConfirmNeeded, "Confirm it's you, then try again.");
        }

        if (updates.Start(input.Version ?? "", admin.Account.SamAccountName, admin.ClientAddress) is { } refused)
        {
            return BrokerResponse.Fail(request.Id, refused.Code, refused.Message);
        }

        return BrokerResponse.Ok(request.Id, updates.Status());
    }

    [LoggerMessage(EventId = 3112, Level = LogLevel.Warning, Message = "Refused to update the broker for {Account}, nothing was changed: they didn't confirm it's them recently enough.")]
    private static partial void LogStaleProof(ILogger logger, string account);
}

/// <summary><see cref="BrokerUpdateOperations.Status"/>: any admin may see what the latest update did.</summary>
public sealed class BrokerUpdateStatusOperation(AdminGate gate, BrokerUpdates updates) : IBrokerOperation
{
    public string Name => BrokerUpdateOperations.Status;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var session))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        return admin is null ? refusal! : BrokerResponse.Ok(request.Id, updates.Status());
    }
}
