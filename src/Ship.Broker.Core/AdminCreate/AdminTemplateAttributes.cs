using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// The attributes a template may fill in, per kind of object: plain descriptive values only. Names, sign-in names, email
/// addresses (which must be unique), account flags, scripts, paths and anything that changes what an account may do are
/// never set by a template; the wizard sets those itself, checked one by one.
/// </summary>
public static class AdminTemplateDefaults
{
    private static readonly string[] Address = ["streetAddress", "postOfficeBox", "l", "st", "postalCode", "c", "co"];

    private static readonly string[] Person =
    [
        "description", "title", "department", "company", "division", "physicalDeliveryOfficeName", "telephoneNumber",
        "facsimileTelephoneNumber", "wWWHomePage", "info", .. Address,
    ];

    private static readonly Dictionary<AdminNewObjectKind, IReadOnlySet<string>> ByKind = new()
    {
        [AdminNewObjectKind.User] = Set([.. Person, "employeeType"]),
        [AdminNewObjectKind.Contact] = Set(Person),
        [AdminNewObjectKind.Group] = Set(["description", "info", "wWWHomePage"]),
        [AdminNewObjectKind.OrganizationalUnit] = Set(["description", "street", "l", "st", "postalCode", "c", "co"]),
        [AdminNewObjectKind.Computer] = Set(["description", "location"]),
    };

    public static IReadOnlySet<string> For(AdminNewObjectKind kind) => ByKind.TryGetValue(kind, out var names) ? names : Set([]);

    private static HashSet<string> Set(IEnumerable<string> names) => new(names, StringComparer.OrdinalIgnoreCase);
}
