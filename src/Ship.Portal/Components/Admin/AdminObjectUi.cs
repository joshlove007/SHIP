using MudBlazor;
using Ship.Channel;

namespace Ship.Portal.Components.Admin;

/// <summary>Icons, labels and links for directory objects, so every list and page shows them the same way.</summary>
internal static class AdminObjectUi
{
    public static string Icon(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.Domain => Icons.Material.Outlined.Domain,
        AdminObjectKind.OrganizationalUnit => Icons.Material.Outlined.FolderSpecial,
        AdminObjectKind.Container => Icons.Material.Outlined.Folder,
        AdminObjectKind.User => Icons.Material.Outlined.Person,
        AdminObjectKind.Group => Icons.Material.Outlined.Groups,
        AdminObjectKind.Computer => Icons.Material.Outlined.Computer,
        AdminObjectKind.Contact => Icons.Material.Outlined.ContactMail,
        AdminObjectKind.ServiceAccount => Icons.Material.Outlined.ManageAccounts,
        _ => Icons.Material.Outlined.Description,
    };

    public static string Label(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.Domain => "Domain",
        AdminObjectKind.OrganizationalUnit => "Organizational unit",
        AdminObjectKind.Container => "Container",
        AdminObjectKind.User => "User",
        AdminObjectKind.Group => "Group",
        AdminObjectKind.Computer => "Computer",
        AdminObjectKind.Contact => "Contact",
        AdminObjectKind.ServiceAccount => "Service account",
        _ => "Object",
    };

    /// <summary>Users open on their own page (password reset and the rest); everything else on the object page.</summary>
    public static string Href(AdminObjectKind kind, Guid id) => kind == AdminObjectKind.User ? $"/admin/users/{id:D}" : Href(id);

    /// <summary>The object page, which sends users on to theirs. For links whose kind isn't known.</summary>
    public static string Href(Guid id) => $"/admin/objects/{id:D}";

    public static bool IsContainer(AdminObjectKind kind) => kind is AdminObjectKind.Domain or AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container;

    /// <summary>
    /// Whether it's in System or Domain Controllers (its top-most part below the domain is one of them), where the broker
    /// never changes permissions. Only decides what the console offers; the broker checks for itself.
    /// </summary>
    public static bool IsInSystemArea(string distinguishedName)
    {
        var top = System.Text.RegularExpressions.Regex.Split(distinguishedName, @"(?<!\\),")
            .Select(part => part.Trim())
            .LastOrDefault(part => part.Length > 0 && !part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase));
        return top is not null && (top.Equals("CN=System", StringComparison.OrdinalIgnoreCase) || top.Equals("OU=Domain Controllers", StringComparison.OrdinalIgnoreCase));
    }

    public static string Scope(AdminGroupScope scope) => scope switch
    {
        AdminGroupScope.DomainLocal => "Domain local",
        AdminGroupScope.Global => "Global",
        AdminGroupScope.Universal => "Universal",
        AdminGroupScope.Builtin => "Built-in local",
        _ => "Unknown",
    };

    /// <summary>Why SHIP won't show <paramref name="what"/> ("LAPS passwords", "BitLocker recovery keys") for a computer.</summary>
    public static string RevealNote(AdminRevealState state, string what) => state switch
    {
        AdminRevealState.TurnedOff => $"Showing {what} is turned off on this broker.",
        AdminRevealState.Critical => $"SHIP never shows {what} of domain controllers.",
        AdminRevealState.Protected => $"This computer is protected (adminCount=1), and actions on protected accounts are turned off on this broker, so SHIP doesn't show its {what}.",
        _ => string.Empty,
    };

    /// <summary>A BitLocker key ID the way the recovery screen shows it, in upper case.</summary>
    public static string KeyId(Guid? keyId) => keyId?.ToString("D").ToUpperInvariant() ?? "Unknown";

    /// <summary>The first RDN's value, unescaped: <c>CN=Smith\, Ann,OU=Staff,...</c> gives <c>Smith, Ann</c>.</summary>
    public static string DnName(string distinguishedName)
    {
        var first = Rdns(distinguishedName).FirstOrDefault() ?? distinguishedName;
        return first.IndexOf('=', StringComparison.Ordinal) is var equals and >= 0 ? Unescape(first[(equals + 1)..]) : first;
    }

    /// <summary>Where an object lives, the way ADUC shows it: <c>example.test/Home/Staff</c>.</summary>
    public static string ContainerPath(string distinguishedName)
    {
        var parts = Rdns(distinguishedName);
        var domain = string.Join('.', parts.Where(IsDomainComponent).Select(DnName));
        var containers = parts.Skip(1).Where(part => !IsDomainComponent(part)).Select(DnName).Reverse();
        return string.Join('/', new[] { domain }.Where(part => part.Length > 0).Concat(containers));

        static bool IsDomainComponent(string rdn) => rdn.StartsWith("DC=", StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> Rdns(string distinguishedName)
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

    private static string Unescape(string value)
    {
        var bytes = new List<byte>();
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '\\' && i + 2 < value.Length && Uri.IsHexDigit(value[i + 1]) && Uri.IsHexDigit(value[i + 2]))
            {
                bytes.Add(Convert.ToByte(value.Substring(i + 1, 2), 16));
                i += 2;
            }
            else if (value[i] == '\\' && i + 1 < value.Length)
            {
                bytes.AddRange(System.Text.Encoding.UTF8.GetBytes(value[i + 1].ToString()));
                i++;
            }
            else
            {
                bytes.AddRange(System.Text.Encoding.UTF8.GetBytes(value[i].ToString()));
            }
        }

        return System.Text.Encoding.UTF8.GetString([.. bytes]);
    }
}

/// <summary>The columns an <see cref="ObjectSearch"/> list shows now.</summary>
/// <param name="Descriptions">Whether any row shown has a description and the column wasn't left out.</param>
/// <param name="Hidden">The columns this person left out.</param>
public sealed record ObjectSearchColumns(bool Descriptions, IReadOnlySet<string> Hidden)
{
    public bool Shows(string column) => !Hidden.Contains(column);
}

/// <summary>A row of <see cref="ObjectSearch"/>: the object, and the columns the list shows.</summary>
public sealed record ObjectSearchRow(AdminObjectSummary Item, ObjectSearchColumns Columns);