using Ship.Broker.Core;
using Ship.Broker.Core.Notifications;

namespace Ship.Tests.Broker;

// Notifications: password expiry details per account, and the addresses notices go to (the recovery email as written in
// My profile or from Recovery, plus a mail attribute per SID).
internal sealed partial class FakeDirectory : INotificationDirectory
{
    /// <summary>The accounts reminders can find, as the directory reads them (before SHIP checks anything).</summary>
    public List<ExpiryCandidate> Expiries { get; } = [];

    /// <summary>The mail attribute per SID.</summary>
    public Dictionary<string, string> Mail { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<ExpirySearch> ExpirySearches { get; } = [];

    /// <summary>When set, looking up an account for a notice fails the way an LDAP error would.</summary>
    public bool FailContactLookups { get; set; }

    /// <summary>Adds an account whose password expires at <paramref name="expires"/>, with a recovery email.</summary>
    /// <param name="change">Changes what the directory reports about it (for example that it needs a smart card).</param>
    public ExpiryCandidate AddExpiring(string rid, string sam, DateTimeOffset expires, string container = "OU=Staff,DC=example,DC=test",
        bool enabled = true, IReadOnlyList<string>? groups = null, Func<ExpiryCandidate, ExpiryCandidate>? change = null)
    {
        var email = $"{sam}@personal.example";
        var account = Add(rid, sam, email, groups: groups, container: container, enabled: enabled);
        var candidate = new ExpiryCandidate(account, expires.AddDays(-90), expires, false, false, false, email, null, groups);
        candidate = change?.Invoke(candidate) ?? candidate;
        Expiries.RemoveAll(existing => existing.Account.Sid == account.Sid);
        Expiries.Add(candidate);
        return candidate;
    }

    public Task<ExpiryScan> FindPasswordExpiriesAsync(ExpirySearch search, CancellationToken cancellationToken)
    {
        ExpirySearches.Add(search);
        var found = Expiries
            .Where(candidate => search.Ous.Any(ou => candidate.Account.DistinguishedName.EndsWith("," + ou, StringComparison.OrdinalIgnoreCase)))
            .Take(search.MaxScanned)
            .Select(candidate => search.WithGroups ? candidate : candidate with { GroupSids = null })
            .ToList();
        return Task.FromResult(new ExpiryScan(found, found.Count, Truncated: false));
    }

    /// <summary>Lockouts the directory reports, and since when each search asked.</summary>
    public List<LockedAccount> Lockouts { get; } = [];

    public List<DateTimeOffset> LockoutSearches { get; } = [];

    public Task<IReadOnlyList<LockedAccount>> FindLockedOutAsync(DateTimeOffset since, int max, CancellationToken cancellationToken)
    {
        LockoutSearches.Add(since);
        return Task.FromResult<IReadOnlyList<LockedAccount>>([.. Lockouts.Where(locked => locked.LockedAt >= since).Take(max)]);
    }

    public Task<NotificationContact?> FindContactAsync(string sid, CancellationToken cancellationToken)
    {
        if (FailContactLookups)
        {
            throw new InvalidOperationException("The lookup failed.");
        }

        var account = SignInAccounts().FirstOrDefault(candidate => candidate.Sid == sid);
        return Task.FromResult(account is null
            ? null
            : new NotificationContact(
                account,
                TextOf(account, Ship.Channel.ProfileAttributes.RecoveryEmail, Recovery.TryGetValue(sid, out var details) ? details.Email : null),
                Mail.TryGetValue(sid, out var mail) ? mail : null));
    }
}

internal sealed partial class FakeDirectory
{
    /// <summary>Group SID to its members, as the admin alerts read them.</summary>
    public Dictionary<string, List<GroupMember>> AlertGroups { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Groups whose members can't be read.</summary>
    public HashSet<string> AlertGroupThrows { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task<IReadOnlyList<GroupMember>?> FindGroupMembersAsync(string groupSid, int max, CancellationToken cancellationToken) =>
        AlertGroupThrows.Contains(groupSid) ? throw new InvalidOperationException("The connection to the DC dropped.") :
        Task.FromResult<IReadOnlyList<GroupMember>?>(AlertGroups.TryGetValue(groupSid, out var members) ? [.. members.Take(max)] : null);

    public Task<string?> FindDomainSidAsync(CancellationToken cancellationToken) => Task.FromResult<string?>(DomainSid);
}
