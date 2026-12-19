using System.Text.RegularExpressions;
using Ship.Channel;

namespace Ship.Portal.ImportExport;

/// <summary>What the admin chose in the export dialog.</summary>
public sealed record ExportChoice(AdminExportFormat Format, IReadOnlyList<string> Attributes);

/// <summary>The attributes an export starts with and offers, by what's exported.</summary>
public static partial class ExportChoices
{
    private static readonly string[] UserDefaults =
        ["sAMAccountName", "userPrincipalName", "givenName", "sn", "displayName", "mail", "title", "department", "company", "telephoneNumber", "description"];

    private static readonly string[] GroupDefaults = ["sAMAccountName", "cn", "description", "groupType", "mail"];

    private static readonly string[] ComputerDefaults = ["cn", "dNSHostName", "operatingSystem", "operatingSystemVersion", "description", "location"];

    private static readonly string[] QueryDefaults = ["cn", "sAMAccountName", "displayName", "description", "mail"];

    private static readonly string[] Common =
    [
        "objectGUID", "objectSid", "cn", "sAMAccountName", "userPrincipalName", "givenName", "sn", "initials", "displayName", "mail", "description", "title",
        "department", "company", "division", "physicalDeliveryOfficeName", "telephoneNumber", "mobile", "manager", "employeeID", "employeeNumber",
        "streetAddress", "l", "st", "postalCode", "co", "info", "memberOf", "member", "managedBy", "groupType", "userAccountControl", "whenCreated",
        "whenChanged", "lastLogonTimestamp", "pwdLastSet", "accountExpires", "dNSHostName", "operatingSystem", "operatingSystemVersion", "location",
    ];

    public static IReadOnlyList<string> Defaults(AdminObjectFilter? list) => list switch
    {
        AdminObjectFilter.User => UserDefaults,
        AdminObjectFilter.Group => GroupDefaults,
        AdminObjectFilter.Computer => ComputerDefaults,
        _ => QueryDefaults,
    };

    public static IReadOnlyList<string> Offered => Common;

    public static bool IsAttributeName(string? name) => name is not null && AttributeName().IsMatch(name);

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();
}
