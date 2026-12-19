using Microsoft.AspNetCore.Components;

namespace Ship.Portal.Components.Layout;

/// <summary>Which part of the site the address is in, for the app bar's "you are here" (aria-current) state.</summary>
internal static class AppNav
{
    /// <summary>The address relative to the site, without the query or fragment.</summary>
    public static string PathOf(NavigationManager navigation)
    {
        var path = navigation.ToBaseRelativePath(navigation.Uri);
        var end = path.IndexOfAny(['?', '#']);
        return end < 0 ? path : path[..end];
    }

    /// <summary>Whether the path is the section itself or a page under it ("admin" for "admin/users/...").</summary>
    public static bool IsCurrent(string path, string section) =>
        path.Equals(section, StringComparison.OrdinalIgnoreCase) ||
        (path.Length > section.Length && path[section.Length] == '/' && path.StartsWith(section, StringComparison.OrdinalIgnoreCase));
}
