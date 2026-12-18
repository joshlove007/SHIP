using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>Where new objects may go: an OU, an ordinary container (such as Users) or the domain itself, never a system container.</summary>
public static class AdminCreateContainers
{
    /// <summary>What the broker reads of a container to decide, on top of what every object summary needs.</summary>
    public static IReadOnlyList<string> Attributes { get; } = [.. AdminObjects.SummaryAttributes, "showInAdvancedViewOnly"];

    private static readonly string[] SpecialContainerClasses = ["builtinDomain", "lostAndFound", "msDS-QuotaContainer"];

    /// <summary>Why <paramref name="container"/> can't hold a new object of <paramref name="kind"/>, or null when it can.</summary>
    public static string? Problem(AdminNewObjectKind kind, AdminEntry container)
    {
        ArgumentNullException.ThrowIfNull(container);
        var classes = container.Texts("objectClass");
        var containerKind = AdminObjectText.KindOf(classes);
        if (!AdminObjectText.IsContainer(containerKind))
        {
            return "Choose an OU or a container to create it in.";
        }

        if (container.Flag("showInAdvancedViewOnly") || classes.Any(name => SpecialContainerClasses.Contains(name, StringComparer.OrdinalIgnoreCase)) ||
            AdminDirectoryText.SplitRdns(container.DistinguishedName).Any(rdn => string.Equals(rdn, "CN=System", StringComparison.OrdinalIgnoreCase)))
        {
            return "SHIP doesn't create objects in system containers. Choose an OU or an ordinary container such as Users.";
        }

        return kind == AdminNewObjectKind.OrganizationalUnit && containerKind == AdminObjectKind.Container
            ? "An OU can only go in the domain or in another OU, not in a container."
            : null;
    }
}
