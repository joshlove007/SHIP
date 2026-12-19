using System.Text.RegularExpressions;

namespace Ship.Core.AppTiles;

/// <summary>
/// How a tile's icon is written in policy.json: nothing (the app's first letter), <c>builtin:</c> and one of
/// <see cref="BuiltIn"/>, or an image the portal stored, named by the SHA-256 of its content and its type (for example
/// <c>3f…9a.png</c>). The portal draws built-in icons itself and serves stored images from its own data folder.
/// </summary>
public static partial class AppTileIcons
{
    public const string BuiltInPrefix = "builtin:";

    public const int MaxLength = 80;

    /// <summary>The image types the portal stores, by the extension in their name.</summary>
    public static readonly IReadOnlyList<string> StoredExtensions = ["png", "svg", "ico", "jpg", "webp"];

    /// <summary>The built-in icons, by name, with what they suit (for the picker).</summary>
    public static readonly IReadOnlyList<(string Name, string Label)> BuiltIn =
    [
        ("apps", "App"),
        ("dashboard", "Dashboard"),
        ("movie", "Movies and TV"),
        ("music", "Music"),
        ("photo", "Photos"),
        ("book", "Books"),
        ("password", "Passwords"),
        ("shield", "Security"),
        ("cloud", "Cloud files"),
        ("storage", "Storage"),
        ("home", "Smart home"),
        ("wifi", "Wi-Fi"),
        ("router", "Network"),
        ("server", "Server"),
        ("mail", "Mail"),
        ("chat", "Chat"),
        ("calendar", "Calendar"),
        ("download", "Downloads"),
        ("game", "Games"),
        ("code", "Code"),
        ("print", "Printer"),
        ("camera", "Cameras"),
        ("school", "School"),
        ("link", "Link"),
    ];

    /// <summary>Whether <paramref name="icon"/> is written one of the ways above (empty counts: no icon).</summary>
    public static bool IsValid(string? icon) =>
        string.IsNullOrEmpty(icon) || BuiltInName(icon) is not null || IsStoredName(icon);

    /// <summary>The built-in icon's name, or null when <paramref name="icon"/> isn't a known built-in one.</summary>
    public static string? BuiltInName(string? icon) =>
        icon is not null && icon.StartsWith(BuiltInPrefix, StringComparison.Ordinal) &&
        BuiltIn.Any(entry => string.Equals(entry.Name, icon[BuiltInPrefix.Length..], StringComparison.Ordinal))
            ? icon[BuiltInPrefix.Length..]
            : null;

    /// <summary>Whether <paramref name="icon"/> names a stored image: 64 lowercase hex digits, a dot and a known extension.</summary>
    public static bool IsStoredName(string? icon) => icon is not null && StoredName().IsMatch(icon);

    [GeneratedRegex(@"\A[0-9a-f]{64}\.(png|svg|ico|jpg|webp)\z", RegexOptions.CultureInvariant)]
    private static partial Regex StoredName();
}
