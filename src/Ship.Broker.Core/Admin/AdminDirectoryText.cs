using Ship.Broker.Core.DirectoryText;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Admin;

/// <summary>Directory text helpers for the admin console.</summary>
public static class AdminDirectoryText
{
    public const string AllUsersFilter = "(&(objectCategory=person)(objectClass=user))";

    /// <summary>
    /// The LDAP filter for a search box entry: a substring match on display name, username, UPN and, unless
    /// <paramref name="includeMail"/> is false (the searcher isn't shown email addresses), mail. Attributes in
    /// <paramref name="hidden"/> aren't searched, so matching can't reveal their values; with none left nothing matches.
    /// </summary>
    public static string UserSearchFilter(string? text, bool includeMail = true, IReadOnlySet<string>? hidden = null)
    {
        text = text?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            return AllUsersFilter;
        }

        var value = LdapFilter.Escape(text);
        string[] searched = includeMail ? ["displayName", "sAMAccountName", "userPrincipalName", "mail"] : ["displayName", "sAMAccountName", "userPrincipalName"];
        var terms = searched.Where(name => hidden?.Contains(name) != true).Select(name => $"({name}=*{value}*)").ToList();
        return terms.Count == 0
            ? "(&(objectCategory=person)(objectClass=user)(!(objectClass=*)))"
            : $"(&(objectCategory=person)(objectClass=user)(|{string.Concat(terms)}))";
    }

    /// <summary>
    /// Whether two DNs name the same object, compared in LDAP's canonical form (escapes decoded, insignificant spaces
    /// dropped, case aside), so the DN a policy names matches the one the directory returns however it's written. An
    /// extended DN (<c>&lt;GUID=...&gt;;CN=...</c>) counts by its plain part. False when either isn't a DN.
    /// </summary>
    public static bool SameDn(string? left, string? right) =>
        left is not null && right is not null && left.Contains('=', StringComparison.Ordinal) && right.Contains('=', StringComparison.Ordinal) &&
        LdapDn.AreEqual(AdminObjectText.ParseLink(left).DistinguishedName, AdminObjectText.ParseLink(right).DistinguishedName);

    /// <summary>krbtgt (RID 502) and the per-RODC krbtgt_NNNNN accounts. SHIP never changes them.</summary>
    public static bool IsCriticalAccount(string sid, string samAccountName)
    {
        ArgumentNullException.ThrowIfNull(sid);
        ArgumentNullException.ThrowIfNull(samAccountName);
        return sid.EndsWith("-502", StringComparison.Ordinal) ||
               samAccountName.Equals("krbtgt", StringComparison.OrdinalIgnoreCase) ||
               samAccountName.StartsWith("krbtgt_", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The container of an object as a readable path, the way ADUC shows it:
    /// <c>CN=Ann,OU=Staff,OU=Home,DC=example,DC=test</c> gives <c>example.test/Home/Staff</c>.
    /// </summary>
    public static string ContainerPath(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var parts = SplitRdns(distinguishedName);
        var domain = string.Join('.', parts.Where(IsDomainComponent).Select(DistinguishedNames.FirstValue));
        var containers = parts.Skip(1).Where(part => !IsDomainComponent(part)).Select(DistinguishedNames.FirstValue).Reverse();
        return string.Join('/', new[] { domain }.Where(part => part.Length > 0).Concat(containers));

        static bool IsDomainComponent(string rdn) => rdn.StartsWith("DC=", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Whether <paramref name="distinguishedName"/> is in the domain's own naming context (<paramref name="domainDn"/>): the
    /// domain itself or below it, but not in another naming context whose name sits under the domain's. Those are the
    /// Configuration and Schema partitions (CN=Configuration,...), the DNS application partitions (DC=DomainDnsZones,...,
    /// DC=ForestDnsZones,...) and child domains: anything whose top part below the domain is CN=Configuration or a DC= name.
    /// </summary>
    public static bool IsInDomainNamingContext(string distinguishedName, string domainDn)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(domainDn);
        if (!People.PeopleDirectoryText.IsWithin(distinguishedName, domainDn))
        {
            return false;
        }

        var parts = SplitRdns(distinguishedName);
        var below = parts.Count - SplitRdns(domainDn).Count;
        if (below == 0)
        {
            return true;
        }

        var top = parts[below - 1].Trim();
        var equals = top.IndexOf('=', StringComparison.Ordinal);
        var type = equals > 0 ? top[..equals].Trim() : top;
        return !type.Equals("DC", StringComparison.OrdinalIgnoreCase) &&
               !(type.Equals("CN", StringComparison.OrdinalIgnoreCase) && DistinguishedNames.FirstValue(top).Equals("Configuration", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The DN of an object's parent (everything after its first RDN), or null for a DN with one RDN.</summary>
    public static string? ParentDn(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var parts = SplitRdns(distinguishedName);
        return parts.Count > 1 && parts.All(part => part.Length > 0) ? string.Join(',', parts.Skip(1)) : null;
    }

    /// <summary>Splits a DN into its RDNs at unescaped commas.</summary>
    internal static List<string> SplitRdns(string distinguishedName)
    {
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
}
