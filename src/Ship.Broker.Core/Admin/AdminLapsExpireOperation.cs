using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminSecretOperations.ExpireLaps"/>: the rules for changing a computer (<see cref="AdminSecretGate.Purpose.Change"/>),
/// then <see cref="AdminLapsExpiry"/>, which the bulk action uses too. Audited (event 7302).
/// </summary>
public sealed class AdminLapsExpireOperation(AdminSecretGate secrets, AdminLapsExpiry expiry) : IDirectoryWriteOperation
{
    private const string Action = "expire LAPS password";
    private const int Attempts = 3;

    public string Name => AdminSecretOperations.ExpireLaps;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        for (var attempt = 1; ; attempt++)
        {
            // Every attempt reads the computer and checks it again: after a conflict it may have become a domain controller.
            var (admin, computer, refusal) = await secrets.EnterAsync(request, input.Session, target, Action, AdminSecretGate.Purpose.Change, cancellationToken);
            if (refusal is not null)
            {
                return refusal;
            }

            var result = await secrets.ApplyAsync(admin!, Action, computer!, () => expiry.ExpireAsync(admin!.Account, computer!.Id, cancellationToken));
            if (result.Outcome is not { } outcome)
            {
                return secrets.Refuse(request, admin!, Action, computer!.Label, AdminSecretErrorCodes.NotManaged,
                    "LAPS doesn't manage this computer's password (no expiry is set), or you can't read it, so there's nothing to expire.", "no LAPS expiry set or readable");
            }

            if (outcome == AdminChangeOutcome.Conflict && attempt < Attempts)
            {
                continue;
            }

            return outcome == AdminChangeOutcome.Done
                ? BrokerResponse.Ok(request.Id, await secrets.LapsStatusAsync(admin!, computer!, cancellationToken))
                : secrets.Failed(request, admin!, Action, computer!, outcome);
        }
    }
}
