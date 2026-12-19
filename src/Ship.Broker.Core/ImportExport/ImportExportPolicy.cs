using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Queries;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// The <c>ImportExport</c> section of the broker policy: exporting lists and query results as CSV or LDIF, and importing CSV
/// files that create users or change objects, in the directory admin console. Everything runs as the signed-in admin, so
/// Active Directory's permissions still decide; this only narrows it.
/// </summary>
/// <example>
/// <code>
/// "ImportExport": {
///   "Enabled": true,
///   "MaxRows": 500,
///   "MaxExportRows": 5000,
///   "AllowPasswordColumn": false,
///   "AllowedObjectTypes": [ "User", "Group", "Computer", "Contact" ],
///   "Attributes": [ "description", "title", "department" ]
/// }
/// </code>
/// </example>
[SettingsSection("Import and export", Description = "Export lists and query results as CSV or LDIF, and import CSV files that create users or change objects. Imports always start with a preview, and everything runs with the signed-in admin's own Active Directory permissions.", Order = 23)]
public sealed class ImportExportPolicy : IValidatableObject
{
    public const string SectionName = "ImportExport";

    /// <summary>The kinds of object export and import may cover, as the setting names them.</summary>
    public static IReadOnlyDictionary<string, AdminObjectKind> KindNames { get; } = new Dictionary<string, AdminObjectKind>(StringComparer.OrdinalIgnoreCase)
    {
        ["User"] = AdminObjectKind.User,
        ["Group"] = AdminObjectKind.Group,
        ["Computer"] = AdminObjectKind.Computer,
        ["Contact"] = AdminObjectKind.Contact,
    };

    // Names that rename an object or identify it: set only when SHIP creates a user, never by an import on an existing object.
    private static readonly HashSet<string> NeverImported = new(StringComparer.OrdinalIgnoreCase) { "cn", "name", "distinguishedName", "objectGUID" };

    /// <summary>Shows Import and the Export buttons in the admin console. Default: on.</summary>
    [Display(Name = "Turn on import and export", Description = "Shows the Import page and the Export buttons on the Users, Groups and Computers lists and on query results.", Order = 10)]
    public bool Enabled { get; set; } = true;

    /// <summary>The most rows one import may have. Default: 500.</summary>
    [Display(Name = "Most rows per import", Description = "Every row is read and checked in the preview, so a larger number takes longer.", GroupName = "Import", Order = 20)]
    [Range(1, 2000)]
    public int MaxRows { get; set; } = 500;

    /// <summary>
    /// Lets an import take new users' passwords from a column of the file. Off: every new user gets a generated password,
    /// shown once in the results. Passwords from a file are never logged or shown. Default: off.
    /// </summary>
    [Display(Name = "Allow a password column", Description = "Off, every new user gets a generated password, shown once. On, an import may take new users' passwords from the file instead; they're checked against the password rules and never logged or shown.", GroupName = "Import", Order = 30)]
    public bool AllowPasswordColumn { get; set; }

    /// <summary>
    /// Attributes (lDAPDisplayName) an import may set on existing objects and new users, besides a new user's names. The
    /// All attributes tab's rules apply too (read-only and hidden attributes, syntax, permissions). Default: common
    /// descriptive attributes.
    /// </summary>
    [Display(Name = "Attributes imports may set", Description = "Attributes that change how an account signs in (sign-in names, account flags, delegation, service principal names, logon hours and the like), links such as manager, and the recovery email can't be listed. Read-only and hidden attributes are refused too.", GroupName = "Import", Order = 40)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(60)]
    public IReadOnlyList<string> Attributes { get; set; } =
    [
        "givenName", "sn", "initials", "displayName", "description", "title", "department", "company", "division", "physicalDeliveryOfficeName",
        "telephoneNumber", "mobile", "mail", "streetAddress", "l", "st", "postalCode", "employeeID", "employeeNumber", "info", "wWWHomePage",
    ];

    /// <summary>The most objects one export holds. Default: 5,000.</summary>
    [Display(Name = "Most objects per export", Description = "When more match, the file stops there and its name says it's incomplete.", GroupName = "Export", Order = 50)]
    [Range(100, 20000)]
    public int MaxExportRows { get; set; } = 5000;

    /// <summary>The kinds of object export and import cover: User, Group, Computer and Contact. Default: all four.</summary>
    [Display(Name = "Kinds of object", Description = "Choose from User, Group, Computer and Contact. Other objects are left out of exports, and imports never change them.", Order = 60)]
    [MaxLength(4)]
    public IReadOnlyList<string> AllowedObjectTypes { get; set; } = ["User", "Group", "Computer", "Contact"];

    /// <summary><see cref="Attributes"/>, trimmed and without duplicates.</summary>
    public IReadOnlyList<string> AttributeNames =>
        [.. Attributes.Where(name => !string.IsNullOrWhiteSpace(name)).Select(name => name.Trim()).Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary><see cref="AllowedObjectTypes"/> as kinds; a name that isn't one of the four adds none.</summary>
    public IReadOnlySet<AdminObjectKind> Kinds =>
        AllowedObjectTypes.Select(name => KindNames.TryGetValue(name?.Trim() ?? string.Empty, out var kind) ? kind : (AdminObjectKind?)null)
            .OfType<AdminObjectKind>().ToHashSet();

    /// <summary>Whether an import may set <paramref name="attribute"/> at all, whatever the list says: never what bulk actions may never set.</summary>
    public static bool MayImport(string attribute) => QueriesPolicy.MayBulkSet(attribute) && !NeverImported.Contains(attribute);

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Attributes.FirstOrDefault(name => !MayImport(name?.Trim() ?? string.Empty)) is { } refused)
        {
            yield return new ValidationResult(
                $"{refused.Trim()} can't be set by imports: SHIP never writes it, or it changes how accounts sign in. Use the All attributes tab for it.",
                [nameof(Attributes)]);
        }

        if (AllowedObjectTypes.FirstOrDefault(name => !KindNames.ContainsKey(name?.Trim() ?? string.Empty)) is { } unknown)
        {
            yield return new ValidationResult($"{unknown} isn't a kind of object import and export cover. Choose from User, Group, Computer and Contact.", [nameof(AllowedObjectTypes)]);
        }

        if (AllowedObjectTypes.Count == 0)
        {
            yield return new ValidationResult("Choose at least one kind of object, or turn import and export off.", [nameof(AllowedObjectTypes)]);
        }
    }
}
