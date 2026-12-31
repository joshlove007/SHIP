namespace Ship.Broker.Core.Notifications;

/// <summary>
/// Directory calls for notifications. Both run with the broker's own rights (reminders run with nobody signed in, and a
/// notice goes to the owner of an account whoever changed it), and only read: names, addresses and password dates.
/// </summary>
public interface INotificationDirectory
{
    /// <summary>
    /// Users under <see cref="ExpirySearch.Ous"/> whose password could expire (the directory may leave out accounts that are
    /// disabled or whose password never expires; Ship.Broker.Core checks every one again). Reads at most
    /// <see cref="ExpirySearch.MaxScanned"/> entries.
    /// </summary>
    Task<ExpiryScan> FindPasswordExpiriesAsync(ExpirySearch search, CancellationToken cancellationToken);

    /// <summary>Accounts locked out at or after <paramref name="since"/> and not unlocked since, at most <paramref name="max"/>.</summary>
    Task<IReadOnlyList<LockedAccount>> FindLockedOutAsync(DateTimeOffset since, int max, CancellationToken cancellationToken);

    /// <summary>
    /// The accounts in the group with this SID, nested groups and those who have it as their primary group included (not the
    /// groups themselves), at most <paramref name="max"/>; null when there's no such group. A member without a SID or
    /// sAMAccountName (a contact, a foreign security principal) is given by its distinguished name instead.
    /// </summary>
    Task<IReadOnlyList<GroupMember>?> FindGroupMembersAsync(string groupSid, int max, CancellationToken cancellationToken);

    /// <summary>The SID of the directory's domain, or null when it isn't Active Directory.</summary>
    Task<string?> FindDomainSidAsync(CancellationToken cancellationToken);

    /// <summary>The account with this SID and its addresses, or null when there's no such user.</summary>
    Task<NotificationContact?> FindContactAsync(string sid, CancellationToken cancellationToken);

    /// <summary>The SID of a group named by sAMAccountName or distinguished name (from the policy), or null when there's no such group.</summary>
    Task<string?> FindGroupSidAsync(string group, CancellationToken cancellationToken);
}
