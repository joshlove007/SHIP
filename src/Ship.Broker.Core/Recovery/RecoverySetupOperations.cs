using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>The signed-in user's own recovery set-up: the status, "not now", and "still right".</summary>
public abstract class RecoverySetupOperation(SessionResolver sessions, RecoverySetup setup, bool skip, bool confirm) : IBrokerOperation
{
    public abstract string Name { get; }

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        return await sessions.ResolveSessionAsync(input, cancellationToken) is { } session
            ? BrokerResponse.Ok(request.Id, await setup.EvaluateAsync(session, input.PortalSessionId, skip, confirm, cancellationToken))
            : SessionResolver.InvalidSession(request);
    }
}

/// <summary><see cref="RecoveryOperations.SetupStatus"/>.</summary>
public sealed class RecoverySetupStatusOperation(SessionResolver sessions, RecoverySetup setup)
    : RecoverySetupOperation(sessions, setup, skip: false, confirm: false)
{
    public override string Name => RecoveryOperations.SetupStatus;
}

/// <summary><see cref="RecoveryOperations.SetupSkip"/>.</summary>
public sealed class RecoverySetupSkipOperation(SessionResolver sessions, RecoverySetup setup)
    : RecoverySetupOperation(sessions, setup, skip: true, confirm: false)
{
    public override string Name => RecoveryOperations.SetupSkip;
}

/// <summary><see cref="RecoveryOperations.SetupConfirm"/>.</summary>
public sealed class RecoverySetupConfirmOperation(SessionResolver sessions, RecoverySetup setup)
    : RecoverySetupOperation(sessions, setup, skip: false, confirm: true)
{
    public override string Name => RecoveryOperations.SetupConfirm;
}
