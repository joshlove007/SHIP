namespace Ship.Broker.Core.People;

/// <summary>One person, named by objectGUID, as the directory reads them.</summary>
/// <param name="LdapFilter">The person (and anyone in their org chart) must match it, or they're treated as not there.</param>
/// <param name="SearchBases">Where direct reports are searched for; empty means the whole domain.</param>
/// <param name="Attributes">The attributes to read for the person and their org chart.</param>
/// <param name="WithOrgChart">Also follow <c>manager</c> up to the top and find direct reports.</param>
/// <param name="AcceptsReport">
/// The broker's own check on each direct report (excluded OUs, which LDAP can't filter). Only reports it accepts, each once,
/// count towards <see cref="MaxDirectReports"/>, so hidden or repeated ones never use up the limit.
/// </param>
public sealed record PersonLookup(
    Guid Id, string LdapFilter, IReadOnlyList<string> SearchBases, IReadOnlyList<string> Attributes, bool WithOrgChart, Func<PersonEntry, bool>? AcceptsReport = null)
{
    /// <summary>The manager chain stops after this many steps, which also ends loops.</summary>
    public const int MaxManagers = 15;

    /// <summary>At most this many direct reports are read.</summary>
    public const int MaxDirectReports = 200;
}
