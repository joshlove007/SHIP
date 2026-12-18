using Ship.Broker.Core.DirectoryText;

namespace Ship.Broker.Core.Admin;

/// <summary>Directory text helpers for the admin console.</summary>
public static class AdminDirectoryText
{
    public const string AllUsersFilter = "(&(objectCategory=person)(objectClass=user))";

    /// <summary>The LDAP filter for a search box entry: a substring match on display name, username, UPN and mail.</summary>
    public static string UserSearchFilter(string? text)
    {
        text = text?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            return AllUsersFilter;
        }

        var value = LdapFilter.Escape(text);
        return $"(&(objectCategory=person)(objectClass=user)(|(displayName=*{value}*)(sAMAccountName=*{value}*)(userPrincipalName=*{value}*)(mail=*{value}*)))";
    }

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
