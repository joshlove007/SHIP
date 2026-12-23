using System.Text.RegularExpressions;

namespace Ship.Core.Dock;

/// <summary>
/// SHIP's tab in a Dock host, as a path on the host's own origin (what Dock 1.3 calls <c>host.tab</c>). SHIP redirects to
/// the host's origin followed by it, so it can never name another site: no scheme, no <c>//</c>, no backslash, and no query or
/// fragment (SHIP adds <c>?at=</c> itself).
/// </summary>
public static partial class DockTab
{
    public const string Default = "/tab/SHIP";

    public const int MaxLength = 200;

    private const string Characters = "A-Za-z0-9._~!$&'\\(\\)*+,;=:@%\\/\\-";

    /// <summary>The same rule for an input's <c>pattern</c> attribute.</summary>
    public const string HtmlPattern = "(?!.*\\/\\/)\\/[" + Characters + "]*";

    public static bool IsValid(string? path) =>
        path is { Length: > 0 and <= MaxLength } && Path().IsMatch(path) && !path.Contains("//", StringComparison.Ordinal);

    [GeneratedRegex(@"\A/[" + Characters + @"]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex Path();
}
