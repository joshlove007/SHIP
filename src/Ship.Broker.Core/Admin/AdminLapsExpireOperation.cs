using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminSecretOperations.ExpireLaps"/>, as the admin: sets the LAPS expiry (Windows LAPS, legacy LAPS, or both
/// when both manage the computer) to now, so the computer sets a new password the next time it checks, as
/// Set-LapsADPasswordExpirationTime does. The exact value read is removed and the new one added in one modify, so a rotation
/// that happened meanwhile is never undone; it's read and tried again instead. Audited (event 7302).
/// </summary>
public sealed class AdminLapsExpireOperation(AdminSecretGate secrets) : IBrokerOperation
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

        var (admin, computer, refusal) = await secrets.EnterAsync(request, input.Session, target, Action, AdminSecretGate.Purpose.Change, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        var expiries = secrets.Objects.Rules.Without([AdminSecretText.WindowsLapsExpiry, AdminSecretText.LegacyLapsExpiry]);
        for (var attempt = 1; ; attempt++)
        {
            var entry = await secrets.Objects.Directory.ReadAsync(admin!.Account, AdminTarget.FromGuid(computer!.Id), expiries, 1, cancellationToken);
            var now = AdminSecretGate.FileTimeValue(secrets.Now);
            var changes = expiries
                .Where(name => entry?.Raw(name) is [_])
                .Select(name => new AdminModification(name, [entry!.Raw(name)[0]], [now]))
                .ToList();
            if (changes.Count == 0)
            {
                return secrets.Refuse(request, admin, Action, computer.Label, AdminSecretErrorCodes.NotManaged,
                    "LAPS doesn't manage this computer's password (no expiry is set), or you can't read it, so there's nothing to expire.", "no LAPS expiry set or readable");
            }

            var outcome = await secrets.ApplyAsync(admin, Action, computer, () =>
                secrets.Objects.Directory.ModifyAsync(admin.Account, computer.Id, changes, permissive: false, cancellationToken));
            if (outcome == AdminChangeOutcome.Conflict && attempt < Attempts)
            {
                continue;
            }

            if (outcome != AdminChangeOutcome.Done)
            {
                return secrets.Failed(request, admin, Action, computer, outcome);
            }

            secrets.LapsExpired(admin, computer, string.Join(" and ", changes.Select(change =>
                change.Name == AdminSecretText.WindowsLapsExpiry ? "Windows LAPS" : "legacy LAPS")));
            return BrokerResponse.Ok(request.Id, await secrets.LapsStatusAsync(admin, computer, cancellationToken));
        }
    }
}
