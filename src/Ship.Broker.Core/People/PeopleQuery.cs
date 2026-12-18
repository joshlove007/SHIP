namespace Ship.Broker.Core.People;

/// <summary>
/// A people search as the directory runs it. <see cref="LdapFilter"/> is built (and escaped) by the broker from
/// <see cref="Words"/> and the policy's <see cref="SearchAttributes"/>, never by the portal.
/// </summary>
/// <param name="SearchBases">Where to search, sub-OUs included; empty means the whole domain.</param>
/// <param name="Attributes">The attributes to read.</param>
/// <param name="SizeLimit">Stop after this many matches across all bases.</param>
public sealed record PeopleQuery(
    IReadOnlyList<string> Words,
    IReadOnlyList<string> SearchAttributes,
    string LdapFilter,
    IReadOnlyList<string> SearchBases,
    IReadOnlyList<string> Attributes,
    int SizeLimit);
