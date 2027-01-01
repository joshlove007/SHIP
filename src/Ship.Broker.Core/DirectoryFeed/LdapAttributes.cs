namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>Reading whether an LDAP entry has an attribute at all, whatever way the server chose to return it.</summary>
public static class LdapAttributes
{
    /// <summary>
    /// Whether <paramref name="attribute"/> has any value among the entry's returned attributes. Active Directory sends a
    /// many-valued attribute (more than 1500 SPNs, say) in ranges: <c>servicePrincipalName;range=0-1499</c>, with the plain
    /// name empty or missing. A range counts as present; so does the plain name with at least one value.
    /// </summary>
    public static bool HasValues(IEnumerable<(string Name, int Count)> returned, string attribute)
    {
        ArgumentNullException.ThrowIfNull(returned);
        ArgumentException.ThrowIfNullOrEmpty(attribute);
        var ranged = attribute + ";range=";
        return returned.Any(item =>
            (string.Equals(item.Name, attribute, StringComparison.OrdinalIgnoreCase) && item.Count > 0) ||
            (item.Name.StartsWith(ranged, StringComparison.OrdinalIgnoreCase) && item.Count > 0));
    }
}
