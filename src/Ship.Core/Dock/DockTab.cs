using System.Text.RegularExpressions;

namespace Ship.Core.Dock;

/// <summary>
/// SHIP's tab in a Dock host, as a path on the host's own origin (what Dock 1.3 calls <c>host.tab</c>). SHIP redirects to
/// the host's origin followed by it, so it can never name another site: no scheme, no <c>//</c>, no backslash, and no query or
/// fragment (SHIP adds <c>?at=</c> itself), no encoded slash, backslash or control character, and no <c>.</c> or <c>..</c> segment, written plainly or as <c>%2e</c> (Dock §9.1).
/// </summary>
public static partial class DockTab
{
    public const string Default = "/tab/SHIP";

    /// <summary>Dock §9.1: at most 256 characters.</summary>
    public const int MaxLength = 256;

    /// <summary>What to say when <see cref="IsValid"/> refuses a tab.</summary>
    public const string Problem = "Use the tab's path, like /tab/SHIP. No # or ? in it.";

    private const string Characters = "A-Za-z0-9._~!$&'\\(\\)*+,;=:@%\\/\\-";

    /// <summary>The same rule for an input's <c>pattern</c> attribute.</summary>
    public const string HtmlPattern = "(?!.*\\/\\/)(?!.*%(?:[01][0-9A-Fa-f]|7[Ff]|2[Ff]|5[Cc]))(?!.*\\/(?:\\.|%2[eE]){1,2}(?:\\/|$))\\/[" + Characters + "]*";

    // A tab copied from the address bar of a portal with hash links: #Name, /#Name or /tab/#Name.
    private static readonly string[] HashForms = ["/tab/#", "/#", "#"];

    /// <summary>
    /// What someone typed, with a hash link to a tab turned into the tab's path (<c>/#SHIP</c> becomes <c>/tab/SHIP</c>).
    /// Anything else comes back as it was, trimmed; <see cref="IsValid"/> still decides what may be kept.
    /// </summary>
    public static string Normalize(string? typed)
    {
        var text = typed?.Trim() ?? string.Empty;
        var form = HashForms.FirstOrDefault(prefix => text.StartsWith(prefix, StringComparison.Ordinal));
        return form is not null && text.Length > form.Length ? $"/tab/{text[form.Length..]}" : text;
    }

    public static bool IsValid(string? path) =>
        path is { Length: > 0 and <= MaxLength } && Path().IsMatch(path) && !path.Contains("//", StringComparison.Ordinal) &&
        !path.Split('/').Any(IsDotSegment) && !EncodedSeparatorOrControl().IsMatch(path);

    // An encoded slash or backslash (%2f, %5c) or control character (%00-%1f, %7f): a browser or server may decode them
    // into something that leaves the path, such as /%2fother.example.
    [GeneratedRegex("%(?:[01][0-9A-Fa-f]|7[Ff]|2[Ff]|5[Cc])", RegexOptions.CultureInvariant)]
    private static partial Regex EncodedSeparatorOrControl();

    // "." or "..", plainly or percent-encoded: browsers resolve both, so the path could climb out of where it seems to point.
    private static bool IsDotSegment(string segment) =>
        segment.Replace("%2e", ".", StringComparison.OrdinalIgnoreCase) is "." or "..";

    [GeneratedRegex(@"\A/[" + Characters + @"]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex Path();
}
