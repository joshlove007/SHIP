using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminSecretOperations.BitLockerKeys"/>: the BitLocker recovery keys stored under a computer (key IDs and dates,
/// never the recovery passwords), read as the admin.
/// </summary>
public sealed class AdminBitLockerKeysOperation(AdminSecretGate secrets) : IBrokerOperation
{
    public string Name => AdminSecretOperations.BitLockerKeys;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, computer, refusal) = await secrets.EnterAsync(request, input.Session, target, "list BitLocker recovery keys", AdminSecretGate.Purpose.Read, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        var details = computer!.Details;
        var reveal = secrets.RevealState(secrets.Policy.AllowBitLockerReveal, details.IsCritical, details.Summary.IsProtected);
        var search = new AdminEntrySearch(computer.Id, false, AdminObjectFilter.Any, string.Empty, false, true, null,
            AdminSecretText.RecoveryFilter(null), secrets.Objects.Rules.Without(AdminSecretGate.KeyAttributes), AdminSecretGate.MaxKeys);
        var found = await secrets.Objects.Directory.SearchAsync(admin!.Account, search, cancellationToken);
        var keys = found.Entries
            .Select(entry => AdminSecretGate.ToKey(entry, computer.Entry.DistinguishedName, computer.Id, details.Summary.Name, reveal))
            .OfType<AdminBitLockerKey>()
            .DistinctBy(key => key.Id)
            .OrderByDescending(key => key.Added)
            .ToList();
        return BrokerResponse.Ok(request.Id, new AdminBitLockerKeyList(keys, found.More, secrets.RevealSignInUntil(admin)));
    }
}
