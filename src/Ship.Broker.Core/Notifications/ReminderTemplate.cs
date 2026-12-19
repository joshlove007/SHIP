using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// The wording of password expiry reminders: text with <c>{Placeholder}</c>s, filled in per person. Templates come from the
/// policy, so they're checked before they're used (only known placeholders, and in the HTML version only simple formatting:
/// no scripts, forms, images or links anywhere but https and mailto); values put into the HTML version are encoded.
/// </summary>
public static partial class ReminderTemplate
{
    public const string Name = "Name";
    public const string Account = "Account";
    public const string When = "When";
    public const string Days = "Days";
    public const string ExpiresOn = "ExpiresOn";
    public const string ChangePasswordUrl = "ChangePasswordUrl";
    public const string PortalUrl = "PortalUrl";

    /// <summary>Every placeholder a template may use.</summary>
    public static IReadOnlyList<string> Placeholders { get; } = [Name, Account, When, Days, ExpiresOn, ChangePasswordUrl, PortalUrl];

    private static readonly HashSet<string> AllowedTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "p", "br", "strong", "b", "em", "i", "u", "a", "ul", "ol", "li", "div", "span", "h1", "h2", "h3", "hr", "small", "blockquote",
        "table", "thead", "tbody", "tr", "td", "th",
    };

    private static readonly HashSet<string> StyleProperties = new(StringComparer.OrdinalIgnoreCase)
    {
        "color", "background-color", "font-family", "font-size", "font-weight", "font-style", "line-height", "letter-spacing",
        "text-align", "text-decoration", "text-transform", "vertical-align", "white-space",
        "margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
        "padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
        "border", "border-top", "border-right", "border-bottom", "border-left", "border-color", "border-style", "border-width",
        "border-radius", "border-collapse", "border-spacing", "background",
        "width", "max-width", "min-width", "height", "display",
    };

    /// <summary>Why <paramref name="template"/> can't be used, or null. Braces only ever surround a known placeholder.</summary>
    public static string? PlaceholderProblem(string? template)
    {
        if (template is null)
        {
            return null;
        }

        var rest = Placeholder().Replace(template, match =>
            Placeholders.Contains(match.Groups[1].Value, StringComparer.Ordinal) ? string.Empty : "\u0001" + match.Groups[1].Value + "\u0001");
        if (UnknownPlaceholder().Match(rest) is { Success: true } unknown)
        {
            return $"{{{unknown.Groups[1].Value}}} isn't a placeholder. Use {string.Join(", ", Placeholders.Select(name => "{" + name + "}"))}.";
        }

        return rest.Contains('{', StringComparison.Ordinal) || rest.Contains('}', StringComparison.Ordinal)
            ? "Braces are only for placeholders, for example {Name}."
            : null;
    }

    /// <summary>
    /// Why <paramref name="html"/> isn't simple HTML SHIP sends, or null: only the formatting tags in <see cref="AllowedTags"/>,
    /// attributes only <c>href</c> (https, mailto, or a link placeholder) and <c>style</c> (simple formatting without
    /// placeholders, see <see cref="StyleProblem"/>), and no comments, scripts or other markup.
    /// </summary>
    public static string? HtmlProblem(string? html)
    {
        if (string.IsNullOrEmpty(html))
        {
            return null;
        }

        var position = 0;
        while (html.IndexOf('<', position) is var open and >= 0)
        {
            var tag = Tag().Match(html, open);
            if (!tag.Success || tag.Index != open)
            {
                return "Only simple tags like <p>, <strong> and <a href=\"...\"> can be used, without comments or scripts.";
            }

            var name = tag.Groups["name"].Value;
            if (!AllowedTags.Contains(name))
            {
                return $"<{name}> can't be used. Use simple formatting such as <p>, <strong>, <em>, <ul>, <li> and <a>.";
            }

            foreach (Capture attribute in tag.Groups["attribute"].Captures)
            {
                if (AttributeProblem(attribute.Value) is { } problem)
                {
                    return problem;
                }
            }

            position = tag.Index + tag.Length;
        }

        return null;
    }

    private static string? AttributeProblem(string attribute)
    {
        var parts = Attribute().Match(attribute);
        var name = parts.Groups["name"].Value;
        var value = WebUtility.HtmlDecode(parts.Groups["value"].Value).Trim();
        if (name.Equals("href", StringComparison.OrdinalIgnoreCase))
        {
            return value is "{" + ChangePasswordUrl + "}" or "{" + PortalUrl + "}" ||
                   (value.StartsWith("https://", StringComparison.OrdinalIgnoreCase) && !value.Any(char.IsWhiteSpace)) ||
                   (value.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) && !value.Any(char.IsWhiteSpace))
                ? null
                : "Links must start with https:// or mailto:, or be {ChangePasswordUrl} or {PortalUrl}.";
        }

        if (name.Equals("style", StringComparison.OrdinalIgnoreCase))
        {
            return StyleProblem(value);
        }

        return $"The {name} attribute can't be used; only href and style can.";
    }

    /// <summary>
    /// Why a style isn't simple formatting, or null: only the properties in <see cref="StyleProperties"/>, with plain values
    /// (words, numbers, lengths, colors and rgb()/hsl()), so nothing can load (no url(), image-set(), @import or escapes).
    /// Placeholders aren't allowed: HTML encoding doesn't make a value safe inside CSS.
    /// </summary>
    private static string? StyleProblem(string style)
    {
        if (style.Contains('{', StringComparison.Ordinal) || style.Contains('}', StringComparison.Ordinal))
        {
            return "Placeholders can't be used in a style.";
        }

        foreach (var declaration in style.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = StyleDeclaration().Match(declaration);
            if (!parts.Success)
            {
                return $"\"{declaration}\" isn't a style SHIP sends. Use property:value, for example color:#1f2937.";
            }

            var property = parts.Groups["property"].Value;
            if (!StyleProperties.Contains(property))
            {
                return $"The {property} style can't be used. Use simple formatting such as color, font-size, margin, padding or border.";
            }

            if (!StyleValue().IsMatch(parts.Groups["value"].Value))
            {
                return $"The value of {property} can only be words, numbers, sizes and colors, so styles can't load anything.";
            }
        }

        return null;
    }

    /// <summary>Fills in <paramref name="template"/> as plain text.</summary>
    public static string Text(string template, IReadOnlyDictionary<string, string> values)
    {
        ArgumentNullException.ThrowIfNull(template);
        ArgumentNullException.ThrowIfNull(values);
        return Placeholder().Replace(template, match => values.TryGetValue(match.Groups[1].Value, out var value) ? value : string.Empty);
    }

    /// <summary>Fills in <paramref name="template"/> as HTML: every value is encoded.</summary>
    public static string Html(string template, IReadOnlyDictionary<string, string> values)
    {
        ArgumentNullException.ThrowIfNull(template);
        ArgumentNullException.ThrowIfNull(values);
        return Placeholder().Replace(template, match => values.TryGetValue(match.Groups[1].Value, out var value) ? WebUtility.HtmlEncode(value) : string.Empty);
    }

    /// <summary>
    /// An HTML version of a plain text message: paragraphs at blank lines, line breaks kept, and <paramref name="links"/>
    /// (the portal's addresses) made clickable.
    /// </summary>
    public static string HtmlFromText(string text, IEnumerable<string> links)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(links);
        var linkSet = links.Where(link => !string.IsNullOrEmpty(link)).Distinct(StringComparer.Ordinal).ToList();
        var html = new StringBuilder($"<div style=\"{NotificationMail.Style}\">");
        foreach (var paragraph in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split("\n\n", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var lines = paragraph.Split('\n').Select(line =>
            {
                var trimmed = line.Trim();
                return linkSet.Contains(trimmed, StringComparer.Ordinal)
                    ? $"<a href=\"{WebUtility.HtmlEncode(trimmed)}\">{WebUtility.HtmlEncode(trimmed)}</a>"
                    : WebUtility.HtmlEncode(line);
            });
            html.Append("<p>").Append(string.Join("<br>", lines)).Append("</p>");
        }

        return html.Append("</div>").ToString();
    }

    [GeneratedRegex(@"\{([A-Za-z]+)\}", RegexOptions.CultureInvariant)]
    private static partial Regex Placeholder();

    [GeneratedRegex("\u0001([A-Za-z]+)\u0001", RegexOptions.CultureInvariant)]
    private static partial Regex UnknownPlaceholder();

    [GeneratedRegex(@"\G</?(?<name>[A-Za-z][A-Za-z0-9]*)(?<attribute>\s+[A-Za-z-]+\s*=\s*""[^""<>]*"")*\s*/?>", RegexOptions.CultureInvariant)]
    private static partial Regex Tag();

    [GeneratedRegex(@"\A\s*(?<name>[A-Za-z-]+)\s*=\s*""(?<value>[^""]*)""\z", RegexOptions.CultureInvariant)]
    private static partial Regex Attribute();

    [GeneratedRegex(@"\A(?<property>[A-Za-z-]+)\s*:\s*(?<value>.+)\z", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex StyleDeclaration();

    // Words, numbers, lengths, percentages, #colors, font names in single quotes and commas, and rgb()/rgba()/hsl()/hsla()
    // with numbers only; an optional !important at the end.
    [GeneratedRegex(@"\A(?:[A-Za-z0-9#%.,' -]|(?:rgba?|hsla?)\([0-9.,% ]*\))+(?:!important)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex StyleValue();
}
