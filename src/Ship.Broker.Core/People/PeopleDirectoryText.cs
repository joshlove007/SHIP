using System.Text;
using System.Text.RegularExpressions;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.People;

/// <summary>
/// LDAP filters and names for people search. Filters are built here from the policy's allow-listed attribute names and
/// the escaped search text, never from anything else the portal sends.
/// </summary>
public static partial class PeopleDirectoryText
{
    /// <summary>An LDAP attribute name (lDAPDisplayName): a letter, then letters, digits and hyphens.</summary>
    public const string AttributeNamePattern = "^[A-Za-z][A-Za-z0-9-]{0,63}$";

    /// <summary>
    /// An excluded group with more groups than this nested in it (all possible primary groups) is refused: the filter would
    /// get too long to send.
    /// </summary>
    public const int MaxPrimaryGroups = 200;

    /// <summary>Search text is split into at most this many words; each one has to match.</summary>
    public const int MaxWords = 5;

    /// <summary>User accounts, without the built-in Administrator, Guest and krbtgt (critical system objects).</summary>
    public const string PeopleFilter = "(objectCategory=person)(objectClass=user)(!(isCriticalSystemObject=TRUE))";

    /// <summary>userAccountControl without the ACCOUNTDISABLE bit (a bitwise AND match).</summary>
    public const string NotDisabledFilter = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))";

    // Attributes that have their own handling (photos, org chart, identity) or never belong on a card.
    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "jpegPhoto", "thumbnailPhoto", "thumbnailLogo", "objectGUID", "objectSid", "sIDHistory", "manager", "directReports",
        "memberOf", "member", "unicodePwd", "userPassword", "nTSecurityDescriptor", "userAccountControl", "userCertificate",
    };

    private static readonly HashSet<string> EmailAttributes = new(StringComparer.OrdinalIgnoreCase) { "mail", "otherMailbox" };

    private static readonly HashSet<string> PhoneAttributes = new(StringComparer.OrdinalIgnoreCase)
    {
        "telephoneNumber", "otherTelephone", "mobile", "otherMobile", "homePhone", "otherHomePhone", "ipPhone", "otherIpPhone",
        "pager", "otherPager", "facsimileTelephoneNumber", "otherFacsimileTelephoneNumber",
    };

    /// <summary>Whether <paramref name="name"/> may be searched or shown: a well-formed attribute name that isn't reserved.</summary>
    public static bool IsUsableAttribute(string? name) =>
        name is not null && AttributeName().IsMatch(name) && !Reserved.Contains(name);

    public static PersonFieldKind KindOf(string attribute) =>
        EmailAttributes.Contains(attribute) ? PersonFieldKind.Email
        : PhoneAttributes.Contains(attribute) ? PersonFieldKind.Phone
        : PersonFieldKind.Text;

    /// <summary>The words of a search, in order, without repeats.</summary>
    public static IReadOnlyList<string> Words(string? text) =>
        [.. (text ?? string.Empty).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxWords)];

    /// <summary>
    /// Who may appear at all: people (not built-in accounts), optionally not disabled, and not members (nested membership
    /// included) of any of <paramref name="excludedGroupDns"/>. AD doesn't list an account's primary group in memberOf, so
    /// accounts whose primaryGroupID is one of <paramref name="excludedPrimaryGroupIds"/> (an excluded group, or a group
    /// nested in one) are left out too.
    /// </summary>
    public static string VisibilityFilter(bool excludeDisabled, IEnumerable<string> excludedGroupDns, IEnumerable<int>? excludedPrimaryGroupIds = null)
    {
        ArgumentNullException.ThrowIfNull(excludedGroupDns);
        var filter = new StringBuilder("(&").Append(PeopleFilter);
        if (excludeDisabled)
        {
            filter.Append(NotDisabledFilter);
        }

        foreach (var group in excludedGroupDns)
        {
            // LDAP_MATCHING_RULE_IN_CHAIN: members of the group and of every group nested in it.
            filter.Append("(!(memberOf:1.2.840.113556.1.4.1941:=").Append(LdapFilter.Escape(group)).Append("))");
        }

        foreach (var id in (excludedPrimaryGroupIds ?? []).Distinct().Order())
        {
            filter.Append("(!(primaryGroupID=").Append(id.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append("))");
        }

        return filter.Append(')').ToString();
    }

    /// <summary>
    /// <paramref name="visibility"/> plus, for each word, a substring match on any of <paramref name="attributes"/>:
    /// "ann lee" finds Ann Lee (displayName) and Ann in the Lee department alike.
    /// </summary>
    public static string SearchFilter(string visibility, IReadOnlyList<string> words, IReadOnlyList<string> attributes)
    {
        ArgumentNullException.ThrowIfNull(visibility);
        ArgumentNullException.ThrowIfNull(words);
        ArgumentNullException.ThrowIfNull(attributes);
        if (words.Count == 0 || attributes.Count == 0)
        {
            throw new ArgumentException("A search needs at least one word and one attribute.", nameof(words));
        }

        var filter = new StringBuilder("(&").Append(visibility);
        foreach (var word in words)
        {
            var value = LdapFilter.Escape(word);
            filter.Append("(|");
            foreach (var attribute in attributes)
            {
                if (!IsUsableAttribute(attribute))
                {
                    throw new ArgumentException($"'{attribute}' isn't a usable attribute name.", nameof(attributes));
                }

                filter.Append('(').Append(attribute).Append("=*").Append(value).Append("*)");
            }

            filter.Append(')');
        }

        return filter.Append(')').ToString();
    }

    /// <summary>The direct reports of the person at <paramref name="managerDn"/>, among those <paramref name="visibility"/> lets through.</summary>
    public static string DirectReportsFilter(string visibility, string managerDn)
    {
        ArgumentNullException.ThrowIfNull(visibility);
        ArgumentNullException.ThrowIfNull(managerDn);
        return $"(&{visibility}(manager={LdapFilter.Escape(managerDn)}))";
    }

    /// <summary>A DN with the spaces around its RDNs removed, so "OU=Staff, DC=example" and "OU=Staff,DC=example" compare equal.</summary>
    public static string NormalizeDn(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        return string.Join(',', SplitRdns(distinguishedName));
    }

    /// <summary>Whether <paramref name="distinguishedName"/> is <paramref name="container"/> or anywhere below it.</summary>
    public static bool IsWithin(string distinguishedName, string container)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(container);
        var entry = SplitRdns(distinguishedName);
        var parent = SplitRdns(container);
        if (parent.Count == 0 || parent.Count > entry.Count)
        {
            return false;
        }

        var offset = entry.Count - parent.Count;
        for (var i = 0; i < parent.Count; i++)
        {
            if (!string.Equals(entry[offset + i], parent[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Whether a configured group is a DN rather than a sAMAccountName.</summary>
    public static bool LooksLikeDn(string value) =>
        value.Contains('=', StringComparison.Ordinal) && value.Contains(',', StringComparison.Ordinal);

    // Splits at unescaped commas and trims each RDN.
    private static List<string> SplitRdns(string distinguishedName)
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
        return [.. parts.Where(part => part.Length > 0)];
    }

    // AttributeNamePattern, but with \z so a trailing newline doesn't pass as the end.
    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();
}
