using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminSecretOperations.FindBitLocker"/>: BitLocker recovery keys anywhere in the domain by the first 8 characters
/// of their key ID (or the whole ID), like ADUC's BitLocker Recovery Password Viewer. Searched as the admin; only keys
/// directly under a computer the admin can see are listed, never their recovery passwords.
/// </summary>
public sealed class AdminBitLockerFindOperation(AdminSecretGate secrets) : IBrokerOperation
{
    /// <summary>The most recovery objects looked at; the answer is cut to <see cref="AdminBitLockerSearchRequest.MaxResults"/> after checking them.</summary>
    public const int MaxScanned = 100;

    public string Name => AdminSecretOperations.FindBitLocker;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminBitLockerSearchRequest>(request, out var input) || AdminSecretText.KeyIdQuery(input.KeyId) is not { } query)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await secrets.EnterConsoleAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var objects = secrets.Objects;
        var found = await objects.Directory.SearchAsync(admin.Account, new AdminEntrySearch(null, true, AdminObjectFilter.Any, "{" + query, false, true, null,
            AdminSecretText.RecoveryFilter(query), objects.Rules.Without(AdminSecretGate.KeyAttributes), MaxScanned), cancellationToken);
        var candidates = found.Entries
            .Where(entry => AdminSecretText.NameMatches(entry.Text("name") ?? AdminObjectText.ParseLink(entry.DistinguishedName).Name, query))
            .Select(entry => (Entry: entry, Parent: AdminDirectoryText.ParentDn(entry.DistinguishedName)))
            .Where(candidate => candidate.Parent is not null)
            .ToList();
        var parents = candidates.Select(candidate => candidate.Parent!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var computers = new Dictionary<string, (AdminObjectSummary Summary, bool IsCritical)>(StringComparer.OrdinalIgnoreCase);
        if (parents.Count > 0)
        {
            var lookup = await objects.Directory.SearchAsync(admin.Account, new AdminEntrySearch(null, true, AdminObjectFilter.Computer, string.Empty, false, true, null,
                AdminSecretText.ComputersFilter(parents), objects.Rules.Without(AdminObjects.SummaryAttributes), MaxScanned), cancellationToken);
            foreach (var entry in lookup.Entries)
            {
                // The directory's answer is checked, not trusted: only computers whose DN is one of the parents count.
                if (AdminObjects.ToSummary(entry) is { Kind: AdminObjectKind.Computer } summary && parents.Contains(entry.DistinguishedName, StringComparer.OrdinalIgnoreCase))
                {
                    var sid = AdminObjectText.SidText(entry.Bytes("objectSid"));
                    computers[entry.DistinguishedName] = (summary, AdminObjectText.IsCriticalObject(summary.Kind, entry.DistinguishedName, sid, summary.SamAccountName,
                        entry.Number("userAccountControl"), DirectoryText.AccountAttributeText.IsCriticalSystemObject(entry.Text("isCriticalSystemObject"))));
                }
            }
        }

        var policy = secrets.Policy;
        var keys = candidates
            .Select(candidate => computers.TryGetValue(candidate.Parent!, out var computer)
                ? AdminSecretGate.ToKey(candidate.Entry, candidate.Parent!, computer.Summary.Id, computer.Summary.Name,
                    secrets.RevealState(policy.AllowBitLockerReveal, computer.IsCritical, computer.Summary.IsProtected))
                : null)
            .OfType<AdminBitLockerKey>()
            .DistinctBy(key => key.Id)
            .OrderBy(key => key.ComputerName, StringComparer.CurrentCultureIgnoreCase)
            .ThenByDescending(key => key.Added)
            .ToList();
        secrets.Searched(admin, query, keys.Count);
        return BrokerResponse.Ok(request.Id, new AdminBitLockerKeyList(
            [.. keys.Take(AdminBitLockerSearchRequest.MaxResults)], found.More || keys.Count > AdminBitLockerSearchRequest.MaxResults, secrets.RevealSignInUntil(admin)));
    }
}
