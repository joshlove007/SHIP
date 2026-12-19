namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// A helpdesk search as the directory runs it. <see cref="LdapFilter"/> is built and escaped by the broker; the bases come
/// from the policy, never from the portal.
/// </summary>
/// <param name="Accepts">
/// The broker's own check on each match (protected and built-in accounts, the helpdesk user themselves, duplicates from
/// overlapping OUs). Only accepted users count towards <paramref name="SizeLimit"/>.
/// </param>
public sealed record HelpdeskSearch(string Text, string LdapFilter, IReadOnlyList<string> Bases, int SizeLimit, Func<HelpdeskFoundUser, bool> Accepts)
{
    /// <summary>A search looks at no more matches than this in all, so mostly hidden results can't make it run long.</summary>
    public const int MaxScanned = 2000;
}

/// <summary>The accepted users, and whether the search stopped at <see cref="HelpdeskSearch.MaxScanned"/>.</summary>
public sealed record HelpdeskSearchHits(IReadOnlyList<HelpdeskFoundUser> Users, bool StoppedEarly);
