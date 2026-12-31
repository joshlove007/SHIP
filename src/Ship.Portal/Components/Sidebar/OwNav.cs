namespace Ship.Portal.Components.Sidebar;

// The sidebar layout: meant to move to OwnWaters.UI, so nothing in this folder knows about SHIP.

/// <summary>A link in the sidebar. <paramref name="Remove"/> gives it a button of its own that takes it out (a pin).</summary>
public sealed record OwNavItem(string Href, string Label, string Icon, bool Current = false, Func<Task>? Remove = null);

/// <summary>Links under one heading, which folds them; with no title they're always shown.</summary>
public sealed record OwNavGroup(string? Title, IReadOnlyList<OwNavItem> Items, bool Folded = false);

/// <summary>The layout a person chose: the app's top bar, or one sidebar for the whole app.</summary>
public static class OwLayoutChoice
{
    public const string TopBar = "top";
    public const string Sidebar = "sidebar";

    /// <summary>One of the two known values, otherwise null.</summary>
    public static string? Parse(string? value) => value is TopBar or Sidebar ? value : null;

    /// <summary>What the person's profile says, else this browser's cookie, else the app's default.</summary>
    public static string From(string? profile, string? cookie, string appDefault) => Parse(profile) ?? Parse(cookie) ?? appDefault;
}
