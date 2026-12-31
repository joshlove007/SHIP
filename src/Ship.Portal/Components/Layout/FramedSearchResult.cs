using Ship.Core.Dock;
using Ship.Portal.Embedding;

namespace Ship.Portal.Components.Layout;

/// <summary>
/// One result of a Dock host's search (<c>dock:results</c>): navigation only, never an action, a pin, or anything secret.
/// Pages come from the palette's own list; users, groups and computers (as <c>device</c>) from the admin's directory search.
/// </summary>
/// <param name="Kind"><c>page</c>, <c>user</c>, <c>group</c> or <c>device</c>.</param>
/// <param name="Path">A SHIP-local path a host may navigate to.</param>
public sealed record FramedSearchResult(string Kind, string Label, string? Detail, string Path)
{
    private static readonly Dictionary<string, string> Kinds = new(StringComparer.Ordinal)
    {
        [PaletteCatalog.PagesGroup] = DockProtocol.ResultKinds.Page,
        [PaletteCatalog.UsersGroup] = DockProtocol.ResultKinds.User,
        [PaletteCatalog.PeopleGroup] = DockProtocol.ResultKinds.User,
        [PaletteCatalog.GroupsGroup] = DockProtocol.ResultKinds.Group,
        [PaletteCatalog.ComputersGroup] = DockProtocol.ResultKinds.Device,
    };

    /// <summary>
    /// The palette's results as search results, in order, at most <paramref name="max"/>: pages first, then the directory. Only
    /// what the host may navigate to (<paramref name="accountPages"/>: it's allowed the account and password pages;
    /// <paramref name="fullApp"/>: everything works inside it).
    /// </summary>
    public static IReadOnlyList<FramedSearchResult> From(IEnumerable<PaletteItem> items, int max, bool accountPages = false, bool fullApp = false) =>
        [.. items
            .Where(item => Kinds.ContainsKey(item.Group) && IsLocalPath(item.Href) && !FramePaths.RefusesHostNavigation(item.Href, accountPages, fullApp))
            .Select(item => new FramedSearchResult(
                Kinds[item.Group],
                Shorten(item.Label, DockProtocol.Limits.MaxLabelLength),
                item.Detail is null ? null : Shorten(item.Detail, DockProtocol.Limits.MaxDetailLength),
                item.Href))
            .Take(max)];

    /// <summary>A path on SHIP itself: starts with one slash, at most 2048 characters, no backslash, space or control characters.</summary>
    public static bool IsLocalPath(string? path) =>
        path is { Length: > 0 and <= DockProtocol.Limits.MaxPathLength } && path[0] == '/' && (path.Length == 1 || path[1] is not ('/' or '\\')) &&
        !path.Any(c => c <= ' ' || c == '\u007f' || c == '\\') &&
        // Dock §9: still a path on SHIP once dot segments collapse (/a/..//x.example would start with //).
        Uri.TryCreate(LocalBase, path, out var resolved) && resolved.Authority == LocalBase.Authority && !resolved.AbsolutePath.StartsWith("//", StringComparison.Ordinal);

    private static readonly Uri LocalBase = new("https://ship.invalid/");

    private static string Shorten(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";
}
