using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Routing;
using MudBlazor;
using Ship.Channel;
using Ship.Portal.Settings;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// Where the admin is in the directory admin console, and how they got there: one per connection (scoped). A list page
/// (Users, a query's results, Browse...) starts a trail; each object opened from it adds a step, so an object's page can
/// link back to the exact list, filter and page it came from, the console's menu marks the section the admin is working
/// in (a computer opened from Computers stays under Computers), and the list shows the row it came back from. Only
/// addresses the browser actually visited inside the console are kept, so nothing here can point anywhere else.
/// </summary>
public sealed class AdminShell : IDisposable
{
    /// <summary>The console's first page. Only that exact address is this section, not the pages under it.</summary>
    public const string OverviewSection = "/admin";

    /// <summary>The console's sections, in menu order: address, name, icon and group heading.</summary>
    public static readonly IReadOnlyList<AdminSection> Sections =
    [
        new(OverviewSection, "Overview", Icons.Material.Outlined.Dashboard, "Directory"),
        new("/admin/users", "Users", Icons.Material.Outlined.Person, "Directory"),
        new("/admin/groups", "Groups", Icons.Material.Outlined.Groups, "Directory"),
        new("/admin/computers", "Computers", Icons.Material.Outlined.Computer, "Directory"),
        new("/admin/browse", "Browse", Icons.Material.Outlined.AccountTree, "Directory"),
        new("/admin/queries", "Queries", Icons.Material.Outlined.ManageSearch, "Investigate"),
        new("/admin/activity", "Activity", Icons.Material.Outlined.History, "Investigate"),
        new("/admin/reports", "Reports", Icons.Material.Outlined.Assessment, "Investigate"),
        new(PendingAccountsSection, "Pending accounts", Icons.Material.Outlined.HowToReg, "Manage"),
        new("/admin/family", "Family", Icons.Material.Outlined.FamilyRestroom, "Manage"),
        new("/admin/import", "Import", Icons.Material.Outlined.UploadFile, "Manage"),
        new("/admin/stale", "Stale accounts", Icons.Material.Outlined.PersonOff, "Manage"),
        new("/admin/deleted", "Deleted", Icons.Material.Outlined.SettingsBackupRestore, "Manage"),
        new("/admin/password-policies", "Password policies", Icons.Material.Outlined.Policy, "Manage"),
    ];

    /// <summary>
    /// "Connect an app" (a read-only LDAP account for an app). Its address is stable: other apps link to it. Home mode puts it
    /// with people and groups; in Company AD the console's menu lists it under Manage.
    /// </summary>
    public static readonly AdminSection ConnectApp = new("/admin/apps/connect", "Connect an app", Icons.Material.Outlined.Cable, "People and groups");

    /// <summary>Accounts waiting for approval: in the menu only while new accounts need approval.</summary>
    public const string PendingAccountsSection = "/admin/registrations";

    /// <summary>The heading the rest of the console sits under in Home mode.</summary>
    public const string AdvancedGroup = "Advanced";

    /// <summary>
    /// The sections as the menu shows them in <paramref name="mode"/>. Company AD gets <see cref="Sections"/> as they are. Home
    /// puts people and groups up front under friendly names and everything else, deleting nothing, under Advanced. Family joins
    /// people and groups while family accounts are on.
    /// </summary>
    public static IReadOnlyList<AdminSection> SectionsFor(ShipMode mode, bool familyOn = false) =>
        mode != ShipMode.Home
            ? Sections
            : [.. Sections.Select(section => section.Href switch
            {
                OverviewSection => section with { Group = "People and groups" },
                "/admin/users" => section with { Label = "People", Group = "People and groups" },
                "/admin/groups" => section with { Group = "People and groups" },
                PendingAccountsSection => section with { Group = "People and groups" },
                "/admin/family" when familyOn => section with { Group = "People and groups" },
                _ => section with { Group = AdvancedGroup },
            }).Prepend(ConnectApp).OrderBy(section => section.Group == AdvancedGroup ? 1 : 0).ThenBy(section => section.Href == ConnectApp.Href ? 2 : 0)];

    /// <summary>
    /// The sections an admin's menu lists: <see cref="SectionsFor"/> in this mode (Company AD gets Connect an app under
    /// Manage), Pending accounts only while new accounts need approval, and only what this directory connection offers.
    /// </summary>
    public static IReadOnlyList<AdminSection> VisibleSectionsFor(ShipMode mode, AdminCapabilities? capabilities)
    {
        var sections = (mode == ShipMode.Home
                ? SectionsFor(mode, capabilities?.FamilyAccountsOn == true)
                : [.. Sections, ConnectApp with { Group = "Manage" }])
            .Where(section => section.Href != PendingAccountsSection || capabilities?.RegistrationApprovalOn == true);
        if (capabilities?.DirectoryObjects == false)
        {
            var offered = capabilities.ObjectsLimited ? OfferedWithLimitedObjects : OfferedWithoutObjects;
            sections = sections.Where(section => offered.Contains(section.Href));
        }

        return [.. sections];
    }

    /// <summary>The sections offered in direct LDAP mode (no broker): users, and Activity, which says why it's empty.</summary>
    public static readonly IReadOnlyList<string> OfferedWithoutObjects = [OverviewSection, "/admin/users", PendingAccountsSection, "/admin/activity"];

    /// <summary>
    /// The sections offered when the broker offers objects only in part (<see cref="AdminCapabilities.ObjectsLimited"/>, the Linux
    /// broker): users, groups, the tree, Connect an app (which only creates and joins), and Activity, which says why it's empty. The rest of the object pages are refused there.
    /// </summary>
    public static readonly IReadOnlyList<string> OfferedWithLimitedObjects = [OverviewSection, "/admin/users", "/admin/groups", "/admin/browse", PendingAccountsSection, "/admin/activity", "/admin/apps/connect"];

    public const string BrowseSection = "/admin/browse";

    private const int MaxSteps = 12;

    private readonly NavigationManager _navigation;
    private readonly List<AdminPlace> _trail = [];
    private string? _synced;
    private string? _section;

    public AdminShell(NavigationManager navigation)
    {
        _navigation = navigation;
        _navigation.LocationChanged += OnLocationChanged;
        Sync();
    }

    /// <summary>Raised when the section (and so the menu's marked link, or whether the tree shows) changes.</summary>
    public event Action? Changed;

    /// <summary>Raised when <see cref="Advanced"/> changes, so the tree and the list beside it show the same objects.</summary>
    public event Action? AdvancedChanged;

    /// <summary>
    /// Also show what ADUC only shows with Advanced Features (System and the like), in the tree and in Browse's lists alike:
    /// one switch for both, kept while the admin moves around the console.
    /// </summary>
    public bool Advanced
    {
        get;
        set
        {
            if (field != value)
            {
                field = value;
                AdvancedChanged?.Invoke();
            }
        }
    }

    /// <summary>
    /// How many lists on screen show the Advanced switch. With none (an OU's other tabs, an object opened from the tree),
    /// the tree shows it itself, so there's always exactly one.
    /// </summary>
    public int AdvancedSwitches { get; private set; }

    public void AddAdvancedSwitch()
    {
        AdvancedSwitches++;
        AdvancedChanged?.Invoke();
    }

    public void RemoveAdvancedSwitch()
    {
        AdvancedSwitches = Math.Max(0, AdvancedSwitches - 1);
        AdvancedChanged?.Invoke();
    }

    /// <summary>The section the admin is working in (one of <see cref="Sections"/>' addresses), if known yet.</summary>
    public string? Section
    {
        get
        {
            Sync();
            return _section;
        }
    }

    /// <summary>
    /// Whether the page is browsing the directory by location, the only time the OU tree shows: in Browse, or on an OU or
    /// container (and anything opened from one) whichever section it was opened from.
    /// </summary>
    public bool Browsing
    {
        get
        {
            Sync();
            return _section == BrowseSection || _trail.Any(place => place.IsContainer);
        }
    }

    /// <summary>The steps before the page shown now, oldest first (the list it started from, then any objects).</summary>
    public IReadOnlyList<AdminPlace> Before
    {
        get
        {
            Sync();
            return _trail.Count > 1 ? _trail.Take(_trail.Count - 1).ToList() : [];
        }
    }

    /// <summary>Names the page shown now (a list's heading). Lists only change the label a later back link shows.</summary>
    public void Describe(string title)
    {
        Sync();
        if (_trail.Count > 0)
        {
            _trail[^1].Title = title;
        }
    }

    /// <summary>
    /// Names the object page shown now. Opened from a list, it stays in that list's section; opened directly, it goes in
    /// the section for its kind. The list it came from will show it again on return.
    /// </summary>
    public void DescribeObject(string title, Guid id, AdminObjectKind kind)
    {
        Sync();
        if (_trail.Count == 0)
        {
            return;
        }

        var current = _trail[^1];
        current.Title = title;
        if (_trail.Count > 1)
        {
            _trail[^2].Focus = id;
        }

        var browsing = Browsing;
        current.IsContainer = AdminObjectUi.IsContainer(kind);
        current.Section ??= SectionFor(kind);
        if (!SetSection(current.Section) && browsing != Browsing)
        {
            Changed?.Invoke();
        }
    }

    /// <summary>
    /// The object to show again (once) on the list shown now, after coming back to it from that object. With the rows
    /// <paramref name="shown"/>, only when it's one of them (a list that starts on its first page keeps it otherwise).
    /// </summary>
    public Guid? TakeFocus(IEnumerable<Guid>? shown = null)
    {
        Sync();
        if (_trail.Count > 0 && _trail[^1].Focus is { } focus && (shown is null || shown.Contains(focus)))
        {
            _trail[^1].Focus = null;
            return focus;
        }

        return null;
    }

    /// <summary>The section an object of <paramref name="kind"/> belongs to when nothing says where it was opened from.</summary>
    public static string SectionFor(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.User => "/admin/users",
        AdminObjectKind.Group => "/admin/groups",
        AdminObjectKind.Computer => "/admin/computers",
        _ => BrowseSection,
    };

    /// <summary>A section's name, for links back to it.</summary>
    public static string LabelOf(string? section) => Sections.Append(ConnectApp).FirstOrDefault(item => item.Href == section)?.Label ?? "Directory admin";

    private void OnLocationChanged(object? sender, LocationChangedEventArgs e) => Sync();

    // Brings the trail up to date with the address shown now. Called on every navigation and before every answer, so the
    // order in which the router, the layout and the page hear about a navigation doesn't matter.
    private void Sync()
    {
        var url = "/" + _navigation.ToBaseRelativePath(_navigation.Uri).Split('#')[0];
        if (url == _synced)
        {
            return;
        }

        _synced = url;
        var path = url.Split('?')[0].TrimEnd('/');
        var kind = KindOf(path);

        if (kind == PageKind.Outside)
        {
            _trail.Clear();
            SetSection(null);
            return;
        }

        if (kind == PageKind.Transient)
        {
            // The New and Copy wizards: their own Back link, and the object they make opens fresh.
            _trail.Clear();
            SetSection(SectionOfTransient(path));
            return;
        }

        // The same page with another query (a search being typed, another tab), or the same object at its own address
        // (/admin/objects/{id} sends users on to /admin/users/{id}): the step follows it.
        if (_trail.Count > 0 && (string.Equals(_trail[^1].Path, path, StringComparison.OrdinalIgnoreCase) ||
                                 (kind == PageKind.Object && SameObject(_trail[^1].Path, path))))
        {
            _trail[^1].Url = url;
            _trail[^1].Path = path;
            SetSection(_trail[^1].Section);
            return;
        }

        // Back to a page already on the trail (its link, or the browser's Back): the steps after it go.
        var earlier = _trail.FindLastIndex(place => string.Equals(place.Url, url, StringComparison.OrdinalIgnoreCase));
        if (earlier < 0 && kind == PageKind.Object)
        {
            earlier = _trail.FindLastIndex(place => string.Equals(place.Path, path, StringComparison.OrdinalIgnoreCase));
        }

        if (earlier >= 0)
        {
            _trail.RemoveRange(earlier + 1, _trail.Count - earlier - 1);
            _trail[^1].Url = url;
            SetSection(_trail[^1].Section);
            return;
        }

        if (kind == PageKind.List)
        {
            _trail.Clear();
            var section = SectionOfList(path);
            _trail.Add(new AdminPlace(url, path, section));
            SetSection(section);
            return;
        }

        // An object: one more step, in the section of the page it was opened from.
        var from = _trail.Count > 0 ? _trail[^1].Section : null;
        if (_trail.Count >= MaxSteps)
        {
            // Keep the list it all started from.
            _trail.RemoveAt(1);
        }

        _trail.Add(new AdminPlace(url, path, from));
        SetSection(from);
    }

    private bool SetSection(string? section)
    {
        if (section == _section)
        {
            return false;
        }

        _section = section;
        Changed?.Invoke();
        return true;
    }

    private enum PageKind
    {
        Outside,
        List,
        Object,
        Transient,
    }

    private static PageKind KindOf(string path)
    {
        var parts = path.Trim('/').Split('/');
        if (parts.Length < 2 || !parts[0].Equals("admin", StringComparison.OrdinalIgnoreCase))
        {
            return parts is ["admin"] ? PageKind.List : PageKind.Outside;
        }

        // The New, Copy and Delegate control wizards (/admin/new/user, /admin/users/{id}/copy, /admin/objects/{id}/delegate)
        // and Home mode's Add a person (/admin/users/new).
        if (parts[1].Equals("new", StringComparison.OrdinalIgnoreCase) || IsAddPerson(parts) || (parts.Length == 4 && Guid.TryParse(parts[2], out _)))
        {
            return PageKind.Transient;
        }

        return parts.Length == 3 && Guid.TryParse(parts[2], out _) &&
               (parts[1].Equals("users", StringComparison.OrdinalIgnoreCase) || parts[1].Equals("objects", StringComparison.OrdinalIgnoreCase))
            ? PageKind.Object
            : PageKind.List;
    }

    private static bool IsAddPerson(string[] parts) =>
        parts.Length == 3 && parts[1].Equals("users", StringComparison.OrdinalIgnoreCase) && parts[2].Equals("new", StringComparison.OrdinalIgnoreCase);

    private static bool SameObject(string a, string b) =>
        Guid.TryParse(a[(a.LastIndexOf('/') + 1)..], out var first) && Guid.TryParse(b[(b.LastIndexOf('/') + 1)..], out var second) && first == second;

    private static string? SectionOfList(string path) =>
        Sections.Append(ConnectApp).FirstOrDefault(section => path.Equals(section.Href, StringComparison.OrdinalIgnoreCase) ||
                                           (section.Href != OverviewSection && path.StartsWith(section.Href + "/", StringComparison.OrdinalIgnoreCase)))?.Href;

    private static string? SectionOfTransient(string path)
    {
        var parts = path.Trim('/').Split('/');
        if (IsAddPerson(parts))
        {
            return "/admin/users";
        }

        if (parts.Length == 4)
        {
            return parts[1].Equals("users", StringComparison.OrdinalIgnoreCase) ? "/admin/users" : BrowseSection;
        }

        return parts.Length > 2 ? parts[2].ToLowerInvariant() switch
        {
            "user" => "/admin/users",
            "group" => "/admin/groups",
            "computer" => "/admin/computers",
            _ => BrowseSection,
        } : null;
    }

    public void Dispose() => _navigation.LocationChanged -= OnLocationChanged;
}

/// <summary>A section of the directory admin console, for its menu.</summary>
public sealed record AdminSection(string Href, string Label, string Icon, string Group);

/// <summary>A page on the admin's trail: its address as visited, a name for links back to it, and its section.</summary>
public sealed class AdminPlace(string url, string path, string? section)
{
    public string Url { get; set; } = url;

    public string Path { get; set; } = path;

    public string? Section { get; set; } = section;

    /// <summary>The page's name (a list's heading or an object's name); the section's name until the page says.</summary>
    public string? Title { get; set; }

    /// <summary>Whether it's an OU, container or the domain: browsing by location from here on.</summary>
    public bool IsContainer { get; set; }

    /// <summary>The object last opened from here, to show again on return.</summary>
    public Guid? Focus { get; set; }

    public string Label => Title ?? AdminShell.LabelOf(Section);
}
