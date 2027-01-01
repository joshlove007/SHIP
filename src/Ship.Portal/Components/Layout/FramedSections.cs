using MudBlazor;
using Ship.Portal.Embedding;

namespace Ship.Portal.Components.Layout;

/// <summary>One of SHIP's sections in a frame's slim row, and in a Dock host's bar (<c>dock:sections</c>).</summary>
/// <param name="Id">Stable and short, as in the manifest: <c>me</c>, <c>family</c>, <c>people</c>, <c>helpdesk</c>, <c>admin</c>.</param>
/// <param name="Svg">MudBlazor's icon, for SHIP's own row only (Dock sections carry no icons).</param>
/// <param name="Path">A SHIP-local path.</param>
/// <param name="Console">Part of the admin console or the helpdesk: only for hosts allowed the console.</param>
internal sealed record FramedSection(string Id, string Label, string Svg, string Path, bool Console);

/// <summary>Which sections a framed page offers: what the signed-in person may use, and only pages a frame may show.</summary>
internal static class FramedSections
{
    /// <summary>
    /// The sections for this person (none when signed out: a Dock host then shows none). Settings only where everything works
    /// inside the host; elsewhere it opens in its own window.
    /// </summary>
    /// <param name="consoleInFrames">Whether any host may show the console at all (FrameScope and the pairings).</param>
    /// <param name="settingsHere">Whether everything works inside this page's host.</param>
    /// <param name="isParent">A parent with family accounts: My family, which Home would otherwise be the only way to.</param>
    public static IReadOnlyList<FramedSection> Build(bool signedIn, bool isAdmin, bool isHelpdesk, bool peopleEnabled, bool consoleInFrames,
        bool settingsHere = false, bool isParent = false)
    {
        if (!signedIn)
        {
            return [];
        }

        // No Home: in a frame it only goes on to the most useful page (Home.FramedStart), which has its own section.
        var sections = new List<FramedSection>
        {
            new("me", "My profile", Icons.Material.Outlined.AccountCircle, "/me", false),
        };
        if (isParent)
        {
            sections.Add(new("family", "My family", Icons.Material.Outlined.FamilyRestroom, "/family", false));
        }

        if (peopleEnabled)
        {
            sections.Add(new("people", "People", Icons.Material.Outlined.Groups, "/people", false));
        }

        if (isHelpdesk && consoleInFrames)
        {
            sections.Add(new("helpdesk", "Helpdesk", Icons.Material.Outlined.SupportAgent, "/helpdesk", true));
        }

        if (isAdmin && consoleInFrames)
        {
            sections.Add(new("admin", "Admin", Icons.Material.Outlined.AdminPanelSettings, "/admin", true));
        }

        if (isAdmin && settingsHere)
        {
            sections.Add(new("settings", "Settings", Icons.Material.Outlined.Settings, "/settings", true));
        }

        return sections;
    }

    /// <summary>The section the address is in, or null (the address relative to the site, without query: <see cref="AppNav.PathOf"/>).</summary>
    public static string? CurrentOf(IReadOnlyList<FramedSection> sections, string path) =>
        sections.Where(section => section.Path == "/" ? path.Length == 0 : AppNav.IsCurrent(path, section.Path.TrimStart('/')))
            .Select(section => section.Id).FirstOrDefault();
}
