using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminSecretOperations.RevealBitLocker"/>: one BitLocker recovery password, read as the admin so Active
/// Directory's permissions decide. The recovery object must be directly under the computer named in the request, checked
/// before its password is read. Every time one is shown is audited (event 7301).
/// </summary>
public sealed class AdminBitLockerRevealOperation(AdminSecretGate secrets) : IBrokerOperation
{
    private const string Action = "show BitLocker recovery key";

    // objectClass has a few values (top, msFVE-RecoveryInformation); the rest are single-valued.
    private const int MaxClassValues = 16;

    public string Name => AdminSecretOperations.RevealBitLocker;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminBitLockerKeyRequest>(request, out var input) || AdminTarget.Parse(input.Computer) is not { } target ||
            !Guid.TryParseExact(input.Key?.Trim(), "D", out var keyObject) || keyObject == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, computer, refusal) = await secrets.EnterAsync(request, input.Session, target, Action, AdminSecretGate.Purpose.RevealBitLocker, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        var details = computer!.Details;
        var keyEntry = await secrets.Objects.Directory.ReadAsync(admin!.Account, AdminTarget.FromGuid(keyObject),
            secrets.Objects.Rules.Without(AdminSecretGate.KeyAttributes), MaxClassValues, cancellationToken);
        if (keyEntry is null ||
            AdminSecretGate.ToKey(keyEntry, computer.Entry.DistinguishedName, computer.Id, details.Summary.Name, AdminRevealState.Allowed) is not { } key)
        {
            return secrets.Refuse(request, admin, Action, computer.Label, AdminErrorCodes.NotFound,
                "That recovery key isn't stored for this computer, or you can't see it.", $"recovery object {keyObject:D} isn't one under this computer, or isn't visible to the admin");
        }

        var entry = secrets.Objects.Rules.Hidden.Contains(AdminSecretText.RecoveryPassword) ? null
            : await secrets.Objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(key.Id), [AdminSecretText.RecoveryPassword], 1, cancellationToken);
        try
        {
            if (entry?.Text(AdminSecretText.RecoveryPassword) is not { } password)
            {
                return secrets.Refuse(request, admin, Action, computer.Label, AdminSecretErrorCodes.NotStored,
                    "This key's recovery password isn't stored, or Active Directory doesn't let you read it.", "nothing stored, or not readable by the admin");
            }

            if (!AdminSecretText.IsRecoveryPassword(password))
            {
                secrets.Damaged(admin, computer, "BitLocker recovery password");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError,
                    "The stored recovery password isn't in the format BitLocker writes, so SHIP didn't show it. The broker's event log has the details.");
            }

            secrets.BitLockerShown(admin, computer, key);
            return BrokerResponse.Ok(request.Id, new AdminBitLockerPassword(computer.Id, key.Id, key.KeyId, password));
        }
        finally
        {
            AdminSecretGate.Clear(entry);
        }
    }
}
