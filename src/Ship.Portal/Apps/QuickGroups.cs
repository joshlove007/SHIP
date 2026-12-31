using System.Security.Claims;
using System.Text;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Apps;

/// <summary>One of the groups Home mode suggests, for a level in HomePort (and any other app that wants people sorted that way).</summary>
/// <param name="Level">The HomePort level the group is for.</param>
internal sealed record HomeGroup(string Name, string Level, string Description);

/// <summary>
/// The groups Home mode suggests, one for each level HomePort lets people have (Organizr's levels: Admin 0, Co-Admin 1, Super User 2,
/// Power User 3, User 4, Guest 999). Each is linked in HomePort to the SHIP group
/// of the same name, so they are plain security groups with exactly these names.
/// </summary>
internal static class HomeGroups
{
    public static IReadOnlyList<HomeGroup> Standard { get; } =
    [
        new("HomePort Admins", "Admin", "Run HomePort: everything, including its settings and users."),
        new("HomePort Co-Admins", "Co-Admin", "Help run HomePort, with less than an Admin."),
        new("HomePort Super Users", "Super User", "Trusted members of the household, with more than a Power User."),
        new("HomePort Power Users", "Power User", "Members who get more than everyday access."),
        new("HomePort Users", "User", "Everyday members of the household."),
        new("HomePort Guests", "Guest", "Visitors, with the least access."),
    ];
}

/// <summary>What <see cref="QuickGroups"/> did for one group.</summary>
internal sealed record QuickGroupOutcome(AdminObjectSummary? Group, bool Created, string? ErrorCode, string? ErrorMessage)
{
    public bool Succeeded => Group is not null;
}

/// <summary>A suggested group and whether it exists yet.</summary>
internal sealed record HomeGroupStatus(HomeGroup Group, AdminObjectSummary? Existing);

/// <summary>
/// One-step group creation for the Groups page: a global security group named by the admin, in the domain's Groups OU, else its
/// Users container (or the top of the domain when there is neither), through the broker's ordinary create call, so the admin's own rights and
/// recent sign-in apply. Adding members, nesting groups and removing them stay on the group's own page.
/// </summary>
internal sealed class QuickGroups(AdminClient admin)
{
    public const int MaxNameLength = 64;
    public const int MaxDescriptionLength = 1024;
    private const string UsersContainer = "Users";
    private const string GroupsOu = "Groups";

    /// <summary>What's wrong with a group name, or null.</summary>
    public static string? NameProblem(string? name) =>
        string.IsNullOrWhiteSpace(name) ? "Enter a name for the group."
        : name.Trim().Length > MaxNameLength ? $"Keep the name to {MaxNameLength} characters."
        : name.Any(char.IsControl) ? "Use plain text, on one line."
        : null;

    /// <summary>The group's pre-Windows 2000 name: its name, with the characters Windows refuses turned into hyphens.</summary>
    public static string SamName(string name)
    {
        var sam = new StringBuilder();
        foreach (var c in name.Trim())
        {
            sam.Append("\"/\\[]:;|=,+*?<>@".Contains(c, StringComparison.Ordinal) || char.IsControl(c) ? '-' : c);
        }

        var text = sam.ToString().TrimEnd('.', ' ');
        return text.Length == 0 ? "group" : text;
    }

    /// <summary>
    /// The container a quick group goes in: the top-level OU named Groups when there is one, else the Users container, else the
    /// top of the domain. <paramref name="inGroupsSearch"/> and <paramref name="inUsersSearch"/> are the domain's children matching each name.
    /// </summary>
    internal static AdminObjectSummary ParentFor(IEnumerable<AdminObjectSummary> inGroupsSearch, IEnumerable<AdminObjectSummary> inUsersSearch, AdminObjectSummary root) =>
        inGroupsSearch.FirstOrDefault(IsGroupsOu)
        ?? inUsersSearch.FirstOrDefault(item => item.Kind == AdminObjectKind.Container && string.Equals(item.Name, UsersContainer, StringComparison.OrdinalIgnoreCase))
        ?? root;

    private static bool IsGroupsOu(AdminObjectSummary item) =>
        item.Kind == AdminObjectKind.OrganizationalUnit && string.Equals(item.Name, GroupsOu, StringComparison.OrdinalIgnoreCase);

    /// <summary>Which of the suggested groups exist, found by exact name among the domain's groups.</summary>
    public async Task<BrokerResult<IReadOnlyList<HomeGroupStatus>>> HomeGroupsAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var found = new List<HomeGroupStatus>();
        foreach (var group in HomeGroups.Standard)
        {
            var result = await admin.SearchObjectsAsync(user, group.Name, AdminObjectFilter.Group, 0, cancellationToken, pageSize: 50);
            if (result.Value is not { } list)
            {
                return new BrokerResult<IReadOnlyList<HomeGroupStatus>>(null, result.ErrorCode, result.ErrorMessage);
            }

            // A page of 50 by name is plenty to hold an exact match for one of these names.
            found.Add(new HomeGroupStatus(group, list.Items.FirstOrDefault(item => item.Kind == AdminObjectKind.Group && string.Equals(item.Name, group.Name, StringComparison.OrdinalIgnoreCase))));
        }

        return new BrokerResult<IReadOnlyList<HomeGroupStatus>>(found, null, null);
    }

    /// <summary>
    /// Makes each suggested group that isn't there yet. Stops at the first refusal and says which; the ones made before it stay,
    /// and a second try carries on from there.
    /// </summary>
    public async Task<IReadOnlyList<QuickGroupOutcome>> CreateHomeGroupsAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var status = await HomeGroupsAsync(user, cancellationToken);
        if (status.Value is not { } groups)
        {
            return [new QuickGroupOutcome(null, false, status.ErrorCode, status.ErrorMessage)];
        }

        var outcomes = new List<QuickGroupOutcome>();
        foreach (var (group, existing) in groups.Select(item => (item.Group, item.Existing)))
        {
            if (existing is not null)
            {
                outcomes.Add(new QuickGroupOutcome(existing, false, null, null));
                continue;
            }

            var made = await CreateAsync(user, group.Name, group.Description, cancellationToken);
            outcomes.Add(made);
            if (!made.Succeeded)
            {
                break;
            }
        }

        return outcomes;
    }

    /// <summary>Makes a global security group.</summary>
    public async Task<QuickGroupOutcome> CreateAsync(ClaimsPrincipal user, string name, string? description, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (NameProblem(name) is { } problem)
        {
            return new QuickGroupOutcome(null, false, AdminCreateErrorCodes.InvalidFields, problem);
        }

        var domain = await admin.GetChildrenAsync(user, null, true, false, GroupsOu, 0, AdminChildrenRequest.DefaultPageSize, cancellationToken);
        if (domain.Value?.Parent is not { } root)
        {
            return new QuickGroupOutcome(null, false, domain.ErrorCode, domain.ErrorMessage);
        }

        // Where groups live is up to the directory: an OU called Groups when there is one (SHIP Directory makes it), else the Users container.
        var users = domain.Value.Items.Any(item => IsGroupsOu(item))
            ? null
            : (await admin.GetChildrenAsync(user, null, true, false, UsersContainer, 0, AdminChildrenRequest.DefaultPageSize, cancellationToken)).Value?.Items;
        var parent = ParentFor(domain.Value.Items, users ?? [], root);
        var text = string.IsNullOrWhiteSpace(description) ? null : description.Trim();
        if (text is { Length: > MaxDescriptionLength })
        {
            return new QuickGroupOutcome(null, false, AdminCreateErrorCodes.InvalidFields, $"Keep the description to {MaxDescriptionLength} characters.");
        }

        var created = await admin.CreateAsync(user,
            new AdminCreateRequest(new SessionRequest(string.Empty, string.Empty), AdminNewObjectKind.Group, parent.Id.ToString("D"), name.Trim(), Description: text,
                Group: new AdminNewGroup(SamName(name), AdminNewGroupScope.Global, true)),
            cancellationToken);
        return created.Value is { } result
            ? new QuickGroupOutcome(result.Created, true, null, null)
            : new QuickGroupOutcome(null, false, created.ErrorCode, created.ErrorMessage);
    }
}
