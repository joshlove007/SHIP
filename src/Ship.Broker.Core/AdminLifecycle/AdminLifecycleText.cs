using System.Text.RegularExpressions;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>Names, DNs and the rules about what can be renamed, moved, deleted and created where.</summary>
public static partial class AdminLifecycleText
{
    /// <summary>The longest CN (and OU name) Active Directory takes.</summary>
    public const int MaxCommonNameLength = 64;

    /// <summary>The longest pre-Windows 2000 name for users and computers.</summary>
    public const int MaxUserSamLength = 20;

    /// <summary>The longest pre-Windows 2000 name SHIP sets for groups (ADUC keeps them short too).</summary>
    public const int MaxGroupSamLength = 64;

    public const int MaxUpnLength = 256;

    public const int MaxDisplayNameLength = 256;

    public const int MaxGivenNameLength = 64;

    public const int MaxInitialsLength = 6;

    /// <summary>What can be renamed, moved and deleted. Anything else (the domain, system objects, unknown classes) can't.</summary>
    public static bool IsLifecycleKind(AdminObjectKind kind) => kind is AdminObjectKind.User or AdminObjectKind.Group or AdminObjectKind.Computer
        or AdminObjectKind.Contact or AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container or AdminObjectKind.ServiceAccount;

    public static string KindPlural(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.User => "Users",
        AdminObjectKind.Group => "Groups",
        AdminObjectKind.Computer => "Computers",
        AdminObjectKind.Contact => "Contacts",
        AdminObjectKind.OrganizationalUnit => "OUs",
        AdminObjectKind.Container => "Containers",
        AdminObjectKind.ServiceAccount => "Service accounts",
        _ => "Objects like this",
    };

    /// <summary>A CN or OU name: trimmed, 1 to 64 characters, no control characters. Null when it doesn't fit.</summary>
    public static string? CommonName(string? value)
    {
        var text = value?.Trim();
        return text is { Length: > 0 and <= MaxCommonNameLength } && !text.Any(char.IsControl) ? text : null;
    }

    /// <summary>An optional name (first, last, display): trimmed, within <paramref name="maxLength"/>, no control characters. Empty when cleared.</summary>
    public static bool TryOptionalName(string? value, int maxLength, out string text)
    {
        text = value?.Trim() ?? string.Empty;
        return text.Length <= maxLength && !text.Any(char.IsControl);
    }

    /// <summary>
    /// A pre-Windows 2000 name: trimmed, within <paramref name="maxLength"/>, none of <c>" / \ [ ] : ; | = , + * ? &lt; &gt; @</c>,
    /// no control characters, and not only dots and spaces or ending in a dot. Null when it doesn't fit.
    /// </summary>
    public static string? SamAccountName(string? value, int maxLength)
    {
        var text = value?.Trim();
        return text is { Length: > 0 } && text.Length <= maxLength && SamName().IsMatch(text) && !text.EndsWith('.') && text.Any(c => c is not ('.' or ' '))
            ? text
            : null;
    }

    /// <summary>
    /// A sign-in name: name@suffix with a suffix the directory knows, no spaces or control characters in the name. Returns
    /// it with the suffix written as the directory knows it, or null.
    /// </summary>
    public static string? UserPrincipalName(string? value, IReadOnlyList<string> suffixes)
    {
        ArgumentNullException.ThrowIfNull(suffixes);
        var text = value?.Trim();
        if (text is not { Length: > 2 and <= MaxUpnLength } || text.LastIndexOf('@') is not (> 0 and var at) || !UpnName().IsMatch(text[..at]))
        {
            return null;
        }

        var suffix = suffixes.FirstOrDefault(known => string.Equals(known, text[(at + 1)..], StringComparison.OrdinalIgnoreCase));
        return suffix is null ? null : $"{text[..at]}@{suffix}";
    }

    /// <summary>The attribute naming the object in its DN (CN, OU), as written there.</summary>
    public static string? RdnType(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var equals = distinguishedName.IndexOf('=', StringComparison.Ordinal);
        var type = equals > 0 ? distinguishedName[..equals].Trim() : null;
        return type is not null && RdnTypeName().IsMatch(type) ? type : null;
    }

    public static string Rdn(string type, string value) => $"{type}={RelativeDistinguishedName.EscapeValue(value)}";

    /// <summary>The DN of the object's container.</summary>
    public static string? Parent(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var parts = AdminDirectoryText.SplitRdns(distinguishedName);
        return parts.Count > 1 ? string.Join(',', parts.Skip(1)) : null;
    }

    /// <summary>Whether <paramref name="distinguishedName"/> is <paramref name="ancestor"/> or somewhere inside it.</summary>
    public static bool IsAtOrUnder(string distinguishedName, string ancestor)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(ancestor);
        var parts = AdminDirectoryText.SplitRdns(distinguishedName);
        var root = AdminDirectoryText.SplitRdns(ancestor);
        return parts.Count >= root.Count && parts.Skip(parts.Count - root.Count).SequenceEqual(root, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Whether the object is in the domain's own naming context: at or under the domain's DN, with no other DC= part in between
    /// (the DNS application partitions, child domains) and not under CN=Configuration (Configuration and Schema).
    /// </summary>
    public static bool IsInDomainPartition(string distinguishedName, string domainDn)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(domainDn);
        if (!IsAtOrUnder(distinguishedName, domainDn))
        {
            return false;
        }

        var below = AdminDirectoryText.SplitRdns(distinguishedName).SkipLast(AdminDirectoryText.SplitRdns(domainDn).Count).ToList();
        return !below.Any(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)) &&
               !(below.Count > 0 && below[^1].Equals("CN=Configuration", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Whether the object lives in a part of the domain SHIP leaves alone: CN=System (and everything in it) or the Domain
    /// Controllers OU, directly under the domain.
    /// </summary>
    public static bool IsInSystemArea(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var outside = AdminDirectoryText.SplitRdns(distinguishedName).Where(part => !part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).ToList();
        return outside.Count > 0 && outside[^1] is var top &&
               (top.Equals("CN=System", StringComparison.OrdinalIgnoreCase) || top.Equals("OU=Domain Controllers", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Why objects can't be moved or created in <paramref name="destination"/>, or null when they can: it must be the domain,
    /// an OU, or a plain container (Users and Computers included), outside System and Domain Controllers.
    /// </summary>
    public static string? DestinationProblem(AdminObjectState destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var classes = destination.Details.ObjectClasses;
        bool Is(string name) => classes.Contains(name, StringComparer.OrdinalIgnoreCase);
        var dn = destination.Entry.DistinguishedName;
        var kind = destination.Details.Summary.Kind;
        if (kind is not (AdminObjectKind.Domain or AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container) ||
            (kind == AdminObjectKind.Container && (!Is("container") || Is("builtinDomain") || Is("lostAndFound"))))
        {
            return "Objects go into an OU or a container.";
        }

        if (IsInSystemArea(dn))
        {
            return "SHIP doesn't put objects in System or Domain Controllers.";
        }

        // Users and Computers are marked critical but are where ADUC puts new accounts by default.
        return kind == AdminObjectKind.Container && destination.Details.IsCritical && !IsDefaultContainer(dn)
            ? "SHIP doesn't put objects in this container: Windows marks it as critical to the domain."
            : null;
    }

    /// <summary>Profile and home folder paths, where a copy shows the original's username as %username%, the way ADUC does.</summary>
    public static IReadOnlySet<string> UsernamePaths { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "profilePath", "homeDirectory" };

    public const string UsernamePlaceholder = "%username%";

    /// <summary>How the copy form labels the attributes it usually copies; others show their LDAP name.</summary>
    public static string Label(string attribute) => Labels.TryGetValue(attribute, out var label) ? label : attribute;

    private static readonly Dictionary<string, string> Labels = new(StringComparer.OrdinalIgnoreCase)
    {
        ["company"] = "Company",
        ["department"] = "Department",
        ["title"] = "Job title",
        ["physicalDeliveryOfficeName"] = "Office",
        ["streetAddress"] = "Street",
        ["postOfficeBox"] = "P.O. box",
        ["l"] = "City",
        ["st"] = "State or province",
        ["postalCode"] = "ZIP or postal code",
        ["c"] = "Country code",
        ["co"] = "Country",
        ["countryCode"] = "Country number",
        ["manager"] = "Manager",
        ["profilePath"] = "Profile path",
        ["homeDirectory"] = "Home folder",
        ["homeDrive"] = "Home drive",
        ["scriptPath"] = "Logon script",
        ["wWWHomePage"] = "Web page",
        ["facsimileTelephoneNumber"] = "Fax",
        ["userWorkstations"] = "Log on to",
    };

    private static bool IsDefaultContainer(string distinguishedName) =>
        AdminDirectoryText.SplitRdns(distinguishedName) is [var first, .. var rest] &&
        rest.All(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)) &&
        (first.Equals("CN=Users", StringComparison.OrdinalIgnoreCase) || first.Equals("CN=Computers", StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex("""\A[^"/\\\[\]:;|=,+*?<>@\p{Cc}]+\z""", RegexOptions.CultureInvariant)]
    private static partial Regex SamName();

    [GeneratedRegex("""\A[^\s"/\\\[\]:;|=,+*?<>@()\p{Cc}]{1,64}\z""", RegexOptions.CultureInvariant)]
    private static partial Regex UpnName();

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex RdnTypeName();
}
