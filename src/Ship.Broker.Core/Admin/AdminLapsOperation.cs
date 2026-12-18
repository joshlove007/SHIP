using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminSecretOperations.Laps"/>: when a computer's LAPS password expires, read as the admin. Never the password.</summary>
public sealed class AdminLapsOperation(AdminSecretGate secrets) : IBrokerOperation
{
    public string Name => AdminSecretOperations.Laps;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, computer, refusal) = await secrets.EnterAsync(request, input.Session, target, "read LAPS status", AdminSecretGate.Purpose.Read, cancellationToken);
        return refusal ?? BrokerResponse.Ok(request.Id, await secrets.LapsStatusAsync(admin!, computer!, cancellationToken));
    }
}
