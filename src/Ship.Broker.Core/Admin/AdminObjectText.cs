using System.Globalization;
using System.Text;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>Reading and writing directory text for groups, computers, OUs and the attribute editor.</summary>
public static class AdminObjectText
{
    public const string ContainersFilter =
        "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain)(objectClass=lostAndFound)(objectClass=msDS-QuotaContainer))";

    private const string UsersFilter = "(&(objectCategory=person)(objectClass=user))";
    private const string ContactsFilter = "(&(objectCategory=person)(objectClass=contact))";
    private const string ServiceAccountsFilter = "(|(objectClass=msDS-GroupManagedServiceAccount)(objectClass=msDS-ManagedServiceAccount))";
    private const string NotAdvancedFilter = "(!(showInAdvancedViewOnly=TRUE))";

    private const long ServerTrustAccount = 0x2000;
    private const long PartialSecretsAccount = 0x4000000;

    private static readonly string[] SearchedAttributes = ["name", "displayName", "sAMAccountName", "dNSHostName", "mail"];

    /// <summary>
    /// The LDAP filter for a list or search: the kind of object, the text typed (a substring of the name, display name,
    /// username, DNS name or email, escaped), and whether objects ADUC hides without Advanced Features are included.
    /// Attributes in <paramref name="hidden"/> aren't searched, so matching can't reveal their values.
    /// </summary>
    public static string Filter(AdminObjectFilter kind, string? text, bool containersOnly, bool advanced, IReadOnlySet<string>? hidden = null)
    {
        var parts = new List<string>
        {
            containersOnly ? ContainersFilter : kind switch
            {
                AdminObjectFilter.Container => ContainersFilter,
                AdminObjectFilter.User => UsersFilter,
                AdminObjectFilter.Group => "(objectCategory=group)",
                AdminObjectFilter.Computer => "(objectCategory=computer)",
                AdminObjectFilter.Contact => ContactsFilter,
                AdminObjectFilter.Member => $"(|{UsersFilter}(objectCategory=group)(objectCategory=computer){ContactsFilter}{ServiceAccountsFilter})",
                _ => "(objectClass=*)",
            },
        };

        if (!string.IsNullOrWhiteSpace(text))
        {
            var value = LdapFilter.Escape(text.Trim());
            var terms = SearchedAttributes.Where(name => hidden?.Contains(name) != true).Select(name => $"({name}=*{value}*)").ToList();
            parts.Add(terms.Count == 0 ? "(!(objectClass=*))" : $"(|{string.Concat(terms)})");
        }

        if (!advanced)
        {
            parts.Add(NotAdvancedFilter);
        }

        return parts.Count == 1 ? parts[0] : $"(&{string.Concat(parts)})";
    }

    /// <summary>A filter matching exactly these objectGUIDs, written as the escaped bytes LDAP compares.</summary>
    public static string GuidFilter(IReadOnlyCollection<Guid> ids)
    {
        ArgumentNullException.ThrowIfNull(ids);
        var terms = ids.Select(id => "(objectGUID=" + string.Concat(id.ToByteArray().Select(b => "\\" + b.ToString("x2", CultureInfo.InvariantCulture))) + ")");
        return ids.Count == 1 ? terms.Single() : $"(|{string.Concat(terms)})";
    }

    /// <summary>What kind of object an entry is, from its objectClass values.</summary>
    public static AdminObjectKind KindOf(IReadOnlyCollection<string> objectClasses)
    {
        ArgumentNullException.ThrowIfNull(objectClasses);
        bool Is(string name) => objectClasses.Contains(name, StringComparer.OrdinalIgnoreCase);
        return true switch
        {
            _ when Is("domainDNS") => AdminObjectKind.Domain,
            _ when Is("organizationalUnit") => AdminObjectKind.OrganizationalUnit,
            _ when Is("msDS-GroupManagedServiceAccount") || Is("msDS-ManagedServiceAccount") || Is("msDS-DelegatedManagedServiceAccount") => AdminObjectKind.ServiceAccount,
            _ when Is("computer") => AdminObjectKind.Computer,
            _ when Is("group") => AdminObjectKind.Group,
            _ when Is("user") => AdminObjectKind.User,
            _ when Is("contact") => AdminObjectKind.Contact,
            _ when Is("container") || Is("builtinDomain") || Is("lostAndFound") || Is("msDS-QuotaContainer") => AdminObjectKind.Container,
            _ => AdminObjectKind.Other,
        };
    }

    public static bool IsContainer(AdminObjectKind kind) => kind is AdminObjectKind.Domain or AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container;

    /// <summary>Search text from the portal: optional, at most <paramref name="maxLength"/> characters, no control characters.</summary>
    public static bool IsValidQuery(string? query, int maxLength) => query is null || (query.Length <= maxLength && !query.Any(char.IsControl));

    public static bool IsPrincipal(AdminObjectKind kind) =>
        kind is AdminObjectKind.User or AdminObjectKind.Group or AdminObjectKind.Computer or AdminObjectKind.Contact or AdminObjectKind.ServiceAccount;

    public static AdminGroupScope GroupScope(long groupType) => (groupType & 0xF) switch
    {
        var bits when (bits & 0x1) != 0 => AdminGroupScope.Builtin,
        var bits when (bits & 0x2) != 0 => AdminGroupScope.Global,
        var bits when (bits & 0x4) != 0 => AdminGroupScope.DomainLocal,
        var bits when (bits & 0x8) != 0 => AdminGroupScope.Universal,
        _ => AdminGroupScope.Unknown,
    };

    public static bool IsSecurityGroup(long groupType) => (groupType & 0x80000000) != 0;

    /// <summary>"Global security group", "Domain local distribution group" and so on, the way ADUC lists them.</summary>
    public static string DescribeGroup(long groupType)
    {
        var scope = GroupScope(groupType) switch
        {
            AdminGroupScope.Builtin => "Built-in local",
            AdminGroupScope.Global => "Global",
            AdminGroupScope.DomainLocal => "Domain local",
            AdminGroupScope.Universal => "Universal",
            _ => "Unknown scope",
        };
        return $"{scope} {(IsSecurityGroup(groupType) ? "security" : "distribution")} group";
    }

    /// <summary>
    /// Objects SHIP never changes, whatever AD would allow: krbtgt accounts, domain controllers, the domain itself,
    /// AdminSDHolder (whose permissions are copied onto every protected account) and the containers Windows marks as critical
    /// (Users, Builtin, Domain Controllers, System). Critical users and groups such as Administrator and Domain Admins are
    /// protected accounts instead: they can be changed with a recent sign-in, if the policy allows it.
    /// </summary>
    public static bool IsCriticalObject(AdminObjectKind kind, string distinguishedName, string? sid, string? samAccountName, long? userAccountControl, bool isCriticalSystemObject)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        if (sid is not null && samAccountName is not null && AdminDirectoryText.IsCriticalAccount(sid, samAccountName))
        {
            return true;
        }

        if (userAccountControl is { } flags && (flags & (ServerTrustAccount | PartialSecretsAccount)) != 0)
        {
            return true;
        }

        // A computer whose userAccountControl can't be read could be a domain controller.
        if (userAccountControl is null && kind is AdminObjectKind.Computer or AdminObjectKind.ServiceAccount)
        {
            return true;
        }

        return kind == AdminObjectKind.Domain ||
               distinguishedName.StartsWith("CN=AdminSDHolder,CN=System,", StringComparison.OrdinalIgnoreCase) ||
               (isCriticalSystemObject && !IsPrincipal(kind));
    }

    /// <summary>
    /// A DN value as Active Directory returns it with the extended DN control (<c>&lt;GUID=...&gt;;&lt;SID=...&gt;;CN=...</c>,
    /// GUIDs either as text or as hex), or a plain DN. The name is the first RDN's value.
    /// </summary>
    public static AdminObjectLink ParseLink(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        Guid? id = null;
        var rest = value;
        while (rest.StartsWith('<'))
        {
            var end = rest.IndexOf('>', StringComparison.Ordinal);
            if (end < 0)
            {
                break;
            }

            var part = rest[1..end];
            if (part.StartsWith("GUID=", StringComparison.OrdinalIgnoreCase))
            {
                id = ParseGuid(part[5..]);
            }

            rest = rest[(end + 1)..];
            if (rest.StartsWith(';'))
            {
                rest = rest[1..];
            }
            else
            {
                break;
            }
        }

        return new AdminObjectLink(id, rest.Length == 0 ? string.Empty : DistinguishedNames.FirstValue(rest), rest);
    }

    private static Guid? ParseGuid(string text)
    {
        if (Guid.TryParse(text, out var guid))
        {
            return guid;
        }

        if (text.Length == 32 && text.All(Uri.IsHexDigit))
        {
            return new Guid(Convert.FromHexString(text));
        }

        return null;
    }

    /// <summary>A binary SID as text (S-1-5-21-...), or null when the bytes aren't a SID.</summary>
    public static string? SidText(byte[]? bytes)
    {
        if (bytes is not { Length: >= 8 } || bytes[0] != 1 || bytes.Length != 8 + (bytes[1] * 4))
        {
            return null;
        }

        long authority = 0;
        for (var i = 2; i < 8; i++)
        {
            authority = (authority << 8) | bytes[i];
        }

        var text = new StringBuilder("S-1-").Append(authority.ToString(CultureInfo.InvariantCulture));
        for (var i = 0; i < bytes[1]; i++)
        {
            text.Append('-').Append(BitConverter.ToUInt32(bytes, 8 + (i * 4)).ToString(CultureInfo.InvariantCulture));
        }

        return text.ToString();
    }

    /// <summary>A generalized time (whenCreated, 20261217120000.0Z, up to seven fraction digits) as a point in time.</summary>
    public static DateTimeOffset? GeneralizedTime(string? value) =>
        DateTimeOffset.TryParseExact(value, GeneralizedTimeFormats, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time)
            ? time
            : null;

    private static readonly string[] GeneralizedTimeFormats =
    [
        "yyyyMMddHHmmss'Z'", "yyyyMMddHHmmss.f'Z'", "yyyyMMddHHmmss.ff'Z'", "yyyyMMddHHmmss.fff'Z'", "yyyyMMddHHmmss.ffff'Z'",
        "yyyyMMddHHmmss.fffff'Z'", "yyyyMMddHHmmss.ffffff'Z'", "yyyyMMddHHmmss.fffffff'Z'",
    ];

    /// <summary>
    /// A UTC time (<c>yyMMddHHmm[ss]Z</c>, as UTCTime attributes hold it) as a point in time. The two-digit year is read
    /// the way RFC 5280 says: 50 to 99 are 1950 to 1999, 00 to 49 are 2000 to 2049.
    /// </summary>
    public static DateTimeOffset? UtcTime(string? value)
    {
        if (value is not ({ Length: 11 } or { Length: 13 }) || value[^1] != 'Z' || !value[..^1].All(char.IsAsciiDigit))
        {
            return null;
        }

        int Part(int start) => (value[start] - '0') * 10 + (value[start + 1] - '0');
        var year = Part(0);
        year += year >= 50 ? 1900 : 2000;
        var (month, day, hour, minute, second) = (Part(2), Part(4), Part(6), Part(8), value.Length == 13 ? Part(10) : 0);
        return month is >= 1 and <= 12 && day >= 1 && day <= DateTime.DaysInMonth(year, month) && hour < 24 && minute < 60 && second < 60
            ? new DateTimeOffset(year, month, day, hour, minute, second, TimeSpan.Zero)
            : null;
    }

    /// <summary>A point in time as a UTCTime attribute holds it (<c>yyMMddHHmmssZ</c>), or null outside 1950 to 2049.</summary>
    public static string? ToUtcTime(DateTimeOffset time)
    {
        var utc = time.UtcDateTime;
        return utc.Year is >= 1950 and <= 2049
            ? string.Create(CultureInfo.InvariantCulture, $"{utc.Year % 100:00}{utc:MMddHHmmss}Z")
            : null;
    }

    /// <summary>AD timestamps (FILETIME): 0 means "never/not set" and Int64.MaxValue means "doesn't expire".</summary>
    public static DateTimeOffset? FileTime(long? value)
    {
        if (value is not { } fileTime || fileTime <= 0 || fileTime == long.MaxValue)
        {
            return null;
        }

        try
        {
            return new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime));
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}
