using Ship.Channel;

namespace Ship.Portal.Components.Admin;

/// <summary>Names, icons and links for the New wizards, so the menus and the wizard agree.</summary>
internal static class AdminCreateUi
{
    public static IReadOnlyList<AdminNewObjectKind> Kinds { get; } =
        [AdminNewObjectKind.User, AdminNewObjectKind.Group, AdminNewObjectKind.OrganizationalUnit, AdminNewObjectKind.Contact, AdminNewObjectKind.Computer];

    /// <summary><paramref name="kinds"/> without what the connection can't create: no computer accounts on a limited one.</summary>
    public static IEnumerable<AdminNewObjectKind> Offered(IEnumerable<AdminNewObjectKind> kinds, AdminCapabilities? capabilities) =>
        capabilities?.ObjectsLimited == true ? kinds.Where(kind => kind != AdminNewObjectKind.Computer) : kinds;

    /// <summary>The wizard's address: <c>/admin/new/user</c>, with the container to create it in when there is one.</summary>
    public static string Href(AdminNewObjectKind kind, Guid? container = null) =>
        $"/admin/new/{Slug(kind)}{(container is { } id ? $"?in={id:D}" : string.Empty)}";

    public static string Slug(AdminNewObjectKind kind) => kind switch
    {
        AdminNewObjectKind.User => "user",
        AdminNewObjectKind.Group => "group",
        AdminNewObjectKind.OrganizationalUnit => "ou",
        AdminNewObjectKind.Contact => "contact",
        _ => "computer",
    };

    public static AdminNewObjectKind? Parse(string? slug) => Kinds.Cast<AdminNewObjectKind?>().FirstOrDefault(kind => string.Equals(Slug(kind!.Value), slug, StringComparison.OrdinalIgnoreCase));

    /// <summary>"User", "Organizational unit" and so on, as menu items and headings say it.</summary>
    public static string Label(AdminNewObjectKind kind) => AdminObjectUi.Label(ObjectKind(kind));

    public static string Icon(AdminNewObjectKind kind) => AdminObjectUi.Icon(ObjectKind(kind));

    public static AdminObjectKind ObjectKind(AdminNewObjectKind kind) => kind switch
    {
        AdminNewObjectKind.User => AdminObjectKind.User,
        AdminNewObjectKind.Group => AdminObjectKind.Group,
        AdminNewObjectKind.OrganizationalUnit => AdminObjectKind.OrganizationalUnit,
        AdminNewObjectKind.Contact => AdminObjectKind.Contact,
        _ => AdminObjectKind.Computer,
    };

    /// <summary>
    /// What can be created in a container of <paramref name="kind"/>: anything in an OU or the domain, everything but OUs in
    /// an ordinary container, nothing in system containers such as System (the broker refuses those too).
    /// </summary>
    public static IEnumerable<AdminNewObjectKind> KindsFor(AdminObjectKind kind, string distinguishedName) =>
        !AdminObjectUi.IsContainer(kind) || IsSystem(distinguishedName) ? []
        : kind == AdminObjectKind.Container ? Kinds.Where(item => item != AdminNewObjectKind.OrganizationalUnit)
        : Kinds;

    private static bool IsSystem(string distinguishedName) =>
        distinguishedName.StartsWith("CN=System,", StringComparison.OrdinalIgnoreCase) ||
        distinguishedName.Contains(",CN=System,", StringComparison.OrdinalIgnoreCase);
}
