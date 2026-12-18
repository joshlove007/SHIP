using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>An attribute the query builder offers, and how the broker compares it.</summary>
/// <param name="LdapName">The attribute in the filter (the builder's "Account flags" compares userAccountControl).</param>
/// <param name="IsFileTime">For <see cref="AdminQueryValueType.Days"/>: a FILETIME (pwdLastSet) rather than a generalized time (whenCreated).</param>
/// <param name="Flags">For <see cref="AdminQueryValueType.Flag"/>: the bit of each choice.</param>
internal sealed record QueryAttribute(AdminQueryField Offered, string LdapName, bool IsFileTime = false, IReadOnlyDictionary<string, long>? Flags = null);
