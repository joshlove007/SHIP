using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.Queries;

/// <summary>A query ready to run: the filter the broker built, what to read, and how to fill its columns.</summary>
/// <param name="Keep">Narrows the results further where LDAP can't (for example an expiry date Active Directory computes).</param>
internal sealed record CompiledQuery(string Title, string LdapFilter, IReadOnlyList<CompiledColumn> Columns, IReadOnlyList<string> Attributes, Func<AdminEntry, bool>? Keep = null)
{
    /// <summary>Everything the query reads besides the summary: its columns' attributes and the ones <see cref="Keep"/> needs.</summary>
    public IEnumerable<string> AllAttributes => Attributes.Concat(Columns.SelectMany(column => column.Attributes));
}
