namespace Ship.Broker.Core.People;

/// <summary>
/// A people search as the directory runs it. <see cref="LdapFilter"/> is built (and escaped) by the broker from
/// <see cref="Words"/> and the policy's <see cref="SearchAttributes"/>, never by the portal.
/// </summary>
/// <param name="SearchBases">Where to search, sub-OUs included; empty means the whole domain.</param>
/// <param name="Attributes">The attributes to read.</param>
/// <param name="SizeLimit">Stop after this many people that <paramref name="Accepts"/> lets through, across all bases.</param>
/// <param name="Accepts">
/// The broker's own check on each match (excluded OUs, which LDAP can't filter). Only people it accepts, each once, count
/// towards <paramref name="SizeLimit"/>, so hidden or repeated matches never use up the limit.
/// </param>
public sealed record PeopleQuery(
    IReadOnlyList<string> Words,
    IReadOnlyList<string> SearchAttributes,
    string LdapFilter,
    IReadOnlyList<string> SearchBases,
    IReadOnlyList<string> Attributes,
    int SizeLimit,
    Func<PersonEntry, bool> Accepts)
{
    /// <summary>A search looks at no more matches than this in all, accepted or not, so mostly hidden results can't make it run long.</summary>
    public const int MaxScanned = 5000;
}

/// <summary>What a people search found: the accepted people (each once), and whether it stopped at <see cref="PeopleQuery.MaxScanned"/>.</summary>
public sealed record PeopleSearchHits(IReadOnlyList<PersonEntry> People, bool StoppedEarly);
