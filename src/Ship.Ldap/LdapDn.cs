namespace Ship.Ldap;

/// <summary>Distinguished names as text: splitting into RDNs and comparing them the way LDAP servers do for SHIP's needs.</summary>
internal static class LdapDn
{
    /// <summary>The RDNs of <paramref name="distinguishedName"/>, split at unescaped commas and trimmed.</summary>
    public static List<string> Split(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var parts = new List<string>();
        var start = 0;
        for (var i = 0; i < distinguishedName.Length; i++)
        {
            if (distinguishedName[i] == '\\')
            {
                i++;
            }
            else if (distinguishedName[i] == ',')
            {
                parts.Add(distinguishedName[start..i].Trim());
                start = i + 1;
            }
        }

        parts.Add(distinguishedName[start..].Trim());
        return parts;
    }

    /// <summary>The DN with spaces around RDNs and around each "=" removed, for comparisons.</summary>
    public static string Normalize(string distinguishedName) =>
        string.Join(',', Split(distinguishedName).Select(rdn =>
        {
            var equals = rdn.IndexOf('=', StringComparison.Ordinal);
            return equals < 0 ? rdn : $"{rdn[..equals].Trim()}={rdn[(equals + 1)..].Trim()}";
        }));

    public static bool AreEqual(string? left, string? right) =>
        left is not null && right is not null && string.Equals(Normalize(left), Normalize(right), StringComparison.OrdinalIgnoreCase);

    /// <summary>Whether <paramref name="distinguishedName"/> is <paramref name="container"/> or anywhere below it.</summary>
    public static bool IsWithin(string distinguishedName, string container)
    {
        var entry = Split(Normalize(distinguishedName));
        var parent = Split(Normalize(container));
        if (parent.Count == 0 || parent.Count > entry.Count || parent.Any(rdn => rdn.Length == 0))
        {
            return false;
        }

        var offset = entry.Count - parent.Count;
        return !parent.Where((rdn, i) => !string.Equals(entry[offset + i], rdn, StringComparison.OrdinalIgnoreCase)).Any();
    }
}
