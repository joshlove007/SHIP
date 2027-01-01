using MudBlazor;
using Ship.Broker.Core.Admin;
using Ship.Channel;
using Ship.Portal.Components.Admin;
using Ship.Portal.Components.Settings;
using Ship.Portal.Favorites;
using Ship.Portal.Settings;

namespace Ship.Portal.Components.Layout;

/// <summary>One result in the command palette: where it goes, under which heading.</summary>
public sealed record PaletteItem(string Group, string Label, string? Detail, string Icon, string Href);

/// <summary>
/// What the palette may offer this person, from the broker's answers; anything but a clear yes leaves it out. Only admins
/// get console pages, Settings, the directory search, quick actions and pins.
/// </summary>
public sealed record PaletteAccess(
    bool IsAdmin, bool DirectoryObjects, bool AllowProtectedAccounts, bool IsHelpdesk, bool PeopleEnabled, bool ObjectsLimited = false,
    bool Home = false)
{
    public static readonly PaletteAccess None = new(false, false, false, false, false);
}

/// <summary>What the directory search found for <see cref="Query"/> (the name part of what was typed).</summary>
public sealed record PaletteDirectory(
    string Query,
    IReadOnlyList<AdminUserSummary> Users,
    IReadOnlyList<AdminObjectSummary> Groups,
    IReadOnlyList<AdminObjectSummary> Computers);

/// <summary>The quick actions the palette opens on a user's page (the page's own dialog, with its own checks).</summary>
public enum PaletteUserAction
{
    ResetPassword,
    Unlock,
}

/// <summary>
/// Builds the command palette's results (C34): pages to jump to, the admin's pins, users, groups and computers from the
/// admin search (run as the admin, so they only see what AD lets them read) and quick actions on users. Kept apart from
/// the component so who sees what can be tested on its own.
/// </summary>
public static class PaletteCatalog
{
    public const string ActionParameter = "do";
    public const int MinSearchLength = 2;
    public const int MaxPages = 8;
    public const int MaxPins = 8;
    public const int MaxPerKind = 5;
    public const int MaxActions = 5;

    public const string PagesGroup = "Go to";
    public const string PinnedGroup = "Pinned";
    public const string ActionsGroup = "Actions";
    public const string UsersGroup = "Users";
    /// <summary>The users heading in Home mode.</summary>
    public const string PeopleGroup = "People";
    public const string GroupsGroup = "Groups";
    public const string ComputersGroup = "Computers";

    private sealed record Page(string Label, string Href, string Icon, string? Detail = null, string? Words = null, bool Top = true);

    // Everyone signed in.
    private static readonly Page[] Everyone =
    [
        new("Home", "/", Icons.Material.Outlined.Home, Words: "start apps"),
        new("My profile", "/me", Icons.Material.Outlined.AccountCircle, Words: "me account details phone email photo authenticator sessions security questions"),
        new("Change password", "/password", Icons.Material.Outlined.Password, Words: "new password"),
    ];

    private static readonly Page People = new("People", "/people", Icons.Material.Outlined.Groups, Words: "colleagues directory search org chart");

    private static readonly Page Helpdesk = new("Helpdesk", "/helpdesk", Icons.Material.Outlined.SupportAgent, Words: "caller verify support");

    private const string NewUserPath = "/admin/new/user";
    private const string UnlockPath = "/admin/queries/run/locked-out-users";

    // The console's name in Home mode, as its menu has it.
    private const string HomeAdminDetail = "People and apps";

    // Admins: besides the console's own sections, a few places worth a shortcut, and the Settings sections.
    private static readonly Page[] AdminExtras =
    [
        new("New user", NewUserPath, Icons.Material.Outlined.PersonAdd, "Directory admin", "create add account"),
        new("Settings", "/settings", Icons.Material.Outlined.Settings, Words: "policy configuration"),
        // What to do, for someone who types the verb before knowing who: each opens the list to pick from.
        new("Reset a password", "/admin/users", Icons.Material.Outlined.LockReset, "Directory admin", "someone's forgotten", Top: false),
        new("Unlock an account", UnlockPath, Icons.Material.Outlined.LockOpen, "Directory admin", "locked out", Top: false),
    ];

    private static readonly (string Key, string Title)[] SettingsSections =
    [
        (SettingsMenu.General, "General"),
        ("AppTiles", "App tiles"),
        ("Dock", "Docking"),
        ("EntraSignIn", "Sign in with Microsoft"),
        ("Authenticator", "Authenticator apps"),
        ("ProofOfWork", "Bot check"),
        ("PasswordRules", "Password rules"),
        ("Recovery", "Forgotten passwords"),
        ("SecurityQuestions", "Security questions"),
        ("Registration", "Registration"),
        ("Profile", "Profile editing"),
        ("People", "People search"),
        ("Admin", "Admin console"),
        ("Helpdesk", "Helpdesk"),
        ("Mail", "Mail server"),
        ("MailTemplates", "Emails"),
        ("Notifications", "Notifications"),
        ("Backup", "Backup"),
        ("BrokerUpdates", "Broker updates"),
        (SettingsMenu.Import, "Import from PWM"),
        (SettingsMenu.Transfer, "Export and import settings"),
        (SettingsMenu.Broker, "Broker"),
    ];

    /// <summary>A Settings section's title ("Dock" is "Docking"), or its key in words when it has none here ("OidcClients", "Oidc clients").</summary>
    public static string SettingsTitleOf(string key)
    {
        foreach (var (section, title) in SettingsSections)
        {
            if (string.Equals(section, key, StringComparison.OrdinalIgnoreCase))
            {
                return title;
            }
        }

        var words = System.Text.RegularExpressions.Regex.Replace(key.Trim(), "(?<=[a-z])(?=[A-Z])", " ").ToLowerInvariant();
        return words.Length == 0 ? key : char.ToUpperInvariant(words[0]) + words[1..];
    }

    /// <summary>The address of a quick action on a user's page.</summary>
    public static string ActionHref(Guid user, PaletteUserAction action) =>
        $"/admin/users/{user:D}?{ActionParameter}={(action == PaletteUserAction.Unlock ? "unlock" : "reset")}";

    /// <summary>The quick action named in <c>?do=</c>, or null for anything else.</summary>
    public static PaletteUserAction? ActionOf(string? value) => value switch
    {
        "unlock" => PaletteUserAction.Unlock,
        "reset" => PaletteUserAction.ResetPassword,
        _ => null,
    };

    /// <summary>
    /// "unlock jane", "reset jane" or "reset password for jane": the action asked for and the name to look for; otherwise no
    /// action and the whole text.
    /// </summary>
    public static (PaletteUserAction? Action, string Name) Parse(string? query)
    {
        var text = (query ?? string.Empty).Trim();
        foreach (var (prefix, action) in Verbs)
        {
            if (text.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return (action, text[prefix.Length..].Trim());
            }
        }

        return (null, text);
    }

    private static readonly (string Prefix, PaletteUserAction Action)[] Verbs =
    [
        ("reset password for ", PaletteUserAction.ResetPassword),
        ("reset password ", PaletteUserAction.ResetPassword),
        ("reset ", PaletteUserAction.ResetPassword),
        ("unlock ", PaletteUserAction.Unlock),
    ];

    /// <summary>The name to search the directory for, or null when nothing should be searched (not an admin, too short).</summary>
    public static string? DirectoryQuery(PaletteAccess access, string? query)
    {
        var name = Parse(query).Name;
        return access.IsAdmin && name.Length >= MinSearchLength && name.Length <= AdminUserSearchRequest.MaxQueryLength ? name : null;
    }

    /// <summary>
    /// The results for <paramref name="query"/>, in display order. <paramref name="directory"/> only counts when it's the
    /// search for what's typed now (an older search's results are never shown), and pins and directory results only for
    /// admins.
    /// </summary>
    public static IReadOnlyList<PaletteItem> Build(PaletteAccess access, string? query, IReadOnlyList<AdminPin> pins, PaletteDirectory? directory)
    {
        var (action, name) = Parse(query);
        var text = (query ?? string.Empty).Trim();
        var items = new List<PaletteItem>();

        if (access.IsAdmin)
        {
            items.AddRange(pins
                .Where(pin => SettingsMenu.Matches(text, pin.Label, pin.Detail))
                .Take(MaxPins)
                .Select(pin => new PaletteItem(PinnedGroup, pin.Label, pin.Detail, pin.Icon, pin.Href)));
        }

        if (action is null)
        {
            items.AddRange(Pages(access)
                .Where(page => text.Length == 0 ? page.Top : SettingsMenu.Matches(text, page.Label, page.Detail, page.Words))
                .OrderBy(page => Rank(page.Label, text))
                .Take(MaxPages)
                .Select(page => new PaletteItem(PagesGroup, page.Label, page.Detail, page.Icon, page.Href)));
        }

        if (!access.IsAdmin || directory is null || DirectoryQuery(access, query) is not { } searched ||
            !string.Equals(directory.Query, searched, StringComparison.Ordinal))
        {
            return items;
        }

        var users = directory.Users.Take(MaxPerKind).ToList();
        // krbtgt and the per-RODC krbtgt accounts are never changed, whatever the protected-account setting says.
        var actionable = users
            .Where(user => !AdminDirectoryText.IsCriticalAccount(user.Sid, user.SamAccountName) && (!user.IsProtected || access.AllowProtectedAccounts))
            .ToList();
        IEnumerable<PaletteItem> actions = action switch
        {
            PaletteUserAction.ResetPassword => actionable.Select(ResetItem),
            PaletteUserAction.Unlock => actionable.Where(user => user.LockedOut).Select(UnlockItem),
            _ => actionable.Take(1).Select(ResetItem).Concat(actionable.Where(user => user.LockedOut).Select(UnlockItem)),
        };
        items.AddRange(actions.Take(MaxActions));

        if (action is not null)
        {
            return items;
        }

        items.AddRange(users.Select(user => new PaletteItem(
            access.Home ? PeopleGroup : UsersGroup, user.DisplayName, $"{user.SamAccountName} · {user.OrganizationalUnit}", Icons.Material.Outlined.Person, $"/admin/users/{user.Id:D}")));
        if (access.DirectoryObjects)
        {
            items.AddRange(directory.Groups.Take(MaxPerKind).Select(group => ObjectItem(GroupsGroup, group, Icons.Material.Outlined.Groups)));
            items.AddRange(directory.Computers.Take(MaxPerKind).Select(computer => ObjectItem(ComputersGroup, computer, Icons.Material.Outlined.Computer)));
        }

        return items;
    }

    // Pages named like what's typed come before those found by their other words ("st": Stale accounts before Home).
    private static int Rank(string label, string text)
    {
        if (text.Length == 0 || label.StartsWith(text, StringComparison.OrdinalIgnoreCase))
        {
            return 0;
        }

        return label.Split(' ').Any(word => word.StartsWith(text, StringComparison.OrdinalIgnoreCase)) ? 1
            : label.Contains(text, StringComparison.OrdinalIgnoreCase) ? 2
            : 3;
    }

    private static PaletteItem ResetItem(AdminUserSummary user) => new(
        ActionsGroup, $"Reset password for {user.DisplayName}", user.SamAccountName, Icons.Material.Outlined.LockReset,
        ActionHref(user.Id, PaletteUserAction.ResetPassword));

    private static PaletteItem UnlockItem(AdminUserSummary user) => new(
        ActionsGroup, $"Unlock {user.DisplayName}", $"{user.SamAccountName} · locked out", Icons.Material.Outlined.LockOpen,
        ActionHref(user.Id, PaletteUserAction.Unlock));

    private static PaletteItem ObjectItem(string group, AdminObjectSummary item, string icon) =>
        new(group, item.Name, item.Location, icon, $"/admin/objects/{item.Id:D}");

    private static IEnumerable<Page> Pages(PaletteAccess access)
    {
        foreach (var page in Everyone)
        {
            yield return page;
        }

        if (access.PeopleEnabled)
        {
            yield return People;
        }

        if (access.IsHelpdesk)
        {
            yield return Helpdesk;
        }

        if (!access.IsAdmin)
        {
            yield break;
        }

        var offered = access.ObjectsLimited ? AdminShell.OfferedWithLimitedObjects : AdminShell.OfferedWithoutObjects;
        var console = access.Home ? HomeAdminDetail : "Directory admin";
        foreach (var section in AdminShell.Sections.Where(section => access.DirectoryObjects || offered.Contains(section.Href)))
        {
            // Home mode calls users people, as its menu does; "users" still finds them.
            yield return access.Home && section.Href == "/admin/users"
                ? new Page("People", section.Href, section.Icon, console, $"users {section.Group}")
                : new Page(section.Label, section.Href, section.Icon, console, section.Group);
        }

        // Without the object pages (direct LDAP mode) there's no way to create accounts.
        foreach (var page in AdminExtras.Where(page => (access.DirectoryObjects || access.ObjectsLimited || page.Href != NewUserPath) && (access.DirectoryObjects || page.Href != UnlockPath)))
        {
            yield return !access.Home || page.Detail is null ? page
                // Home mode adds people on its own one-screen page.
                : page.Href == NewUserPath ? page with { Label = "Add a person", Href = "/admin/users/new", Detail = console, Words = $"{page.Words} new user person" }
                : page with { Detail = console };
        }

        foreach (var (key, title) in SettingsSections)
        {
            yield return new Page(title, $"/settings/{key}", SettingsMenu.IconOf(key), "Settings", SettingsMenu.WordsOf(key), Top: false);
        }

        yield return new Page("Guided setup", SetupWizard.BasePath, Icons.Material.Outlined.Checklist, "Settings", "wizard setup", Top: false);
    }
}
