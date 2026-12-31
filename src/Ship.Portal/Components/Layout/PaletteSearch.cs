using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Favorites;
using Ship.Portal.People;
using Ship.Portal.Settings;

namespace Ship.Portal.Components.Layout;

/// <summary>
/// The command palette's look-ups, as the signed-in user: what they may be offered (<see cref="PaletteAccess"/>) and the
/// admin's directory search. Shared by the palette and by a home portal's search (through a framed page), so both always
/// offer exactly the same thing to the same person.
/// </summary>
internal sealed class PaletteSearch(AdminClient admin, HelpdeskClient helpdesk, PeopleClient people, AdminPins pins, ShipModeStore modes)
{
    /// <summary>What this person may be offered, read fresh (the clients keep their own short caches), and their pins key.</summary>
    public async Task<(PaletteAccess Access, string? PinsKey)> LoadAccessAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (user.Identity?.IsAuthenticated != true)
        {
            return (PaletteAccess.None, null);
        }

        var adminTask = admin.GetCapabilitiesAsync(user, cancellationToken);
        var helpdeskTask = helpdesk.GetCapabilitiesAsync(user, cancellationToken);
        var peopleTask = people.GetOptionsAsync(user, cancellationToken);
        var capabilities = (await adminTask).Value;
        var isAdmin = capabilities?.IsAdmin == true;
        var access = new PaletteAccess(
            isAdmin,
            isAdmin && capabilities!.DirectoryObjects,
            isAdmin && capabilities!.AllowProtectedAccounts,
            (await helpdeskTask).Value?.IsHelpdesk == true,
            (await peopleTask).Value?.Enabled == true,
            isAdmin && !capabilities!.DirectoryObjects && capabilities.ObjectsLimited,
            modes.IsHome);
        return (access, isAdmin ? AdminPins.KeyFor(user) : null);
    }

    /// <summary>The admin's pins for <paramref name="pinsKey"/> (none for anyone else).</summary>
    public IReadOnlyList<AdminPin> PinsOf(PaletteAccess access, string? pinsKey) =>
        access.IsAdmin && pinsKey is { } key ? pins.List(key) : [];

    /// <summary>Users, groups and computers named like <paramref name="name"/>, found as the admin (so AD's own rights apply).</summary>
    /// <returns>What was found, and whether any of the searches failed.</returns>
    public async Task<(PaletteDirectory Directory, bool Failed)> SearchDirectoryAsync(
        ClaimsPrincipal user, PaletteAccess access, string name, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(access);
        var objects = access.DirectoryObjects;
        var users = admin.SearchUsersAsync(user, name, 0, cancellationToken);
        var groups = objects ? admin.SearchObjectsAsync(user, name, AdminObjectFilter.Group, 0, cancellationToken, PaletteCatalog.MaxPerKind) : null;
        var computers = objects ? admin.SearchObjectsAsync(user, name, AdminObjectFilter.Computer, 0, cancellationToken, PaletteCatalog.MaxPerKind) : null;
        var found = await users;
        var foundGroups = groups is null ? null : await groups;
        var foundComputers = computers is null ? null : await computers;
        var failed = found.Value is null || foundGroups is { Value: null } || foundComputers is { Value: null };
        return (new PaletteDirectory(
            name,
            found.Value?.Users ?? [],
            foundGroups?.Value?.Items ?? [],
            foundComputers?.Value?.Items ?? []), failed);
    }

    /// <summary>
    /// A Dock host's search, as this person: the pages they may open, and (when <paramref name="includeDirectory"/>) what the
    /// admin's directory search finds, if everything answers within <paramref name="budget"/>; pages alone otherwise. No
    /// pins and no quick actions. The query is never logged.
    /// </summary>
    public async Task<IReadOnlyList<PaletteItem>> FindForHostAsync(
        ClaimsPrincipal user, string query, bool includeDirectory, TimeSpan accessTimeout, TimeSpan budget)
    {
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var access = PaletteAccess.None;
        using (var accessLimit = new CancellationTokenSource(accessTimeout))
        {
            try
            {
                access = (await LoadAccessAsync(user, accessLimit.Token).WaitAsync(accessLimit.Token)).Access;
            }
            catch (OperationCanceledException)
            {
                // Late: the pages everyone may open.
            }
        }

        PaletteDirectory? directory = null;
        if (includeDirectory && PaletteCatalog.DirectoryQuery(access, query) is { } name)
        {
            var left = budget - System.Diagnostics.Stopwatch.GetElapsedTime(started);
            using var limit = new CancellationTokenSource(left > TimeSpan.Zero ? left : TimeSpan.Zero);
            try
            {
                directory = (await SearchDirectoryAsync(user, access, name, limit.Token).WaitAsync(limit.Token)).Directory;
            }
            catch (OperationCanceledException)
            {
                // Late: pages only.
            }
        }

        return PaletteCatalog.Build(access, query, [], directory);
    }
}
