using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Ship.Core.Mail;

/// <summary>
/// Checks and fills in an email's wording. It's plain text with <c>{Placeholder}</c>s from the email's own list, never a
/// template language: one pass replaces each placeholder with its value, so a value that looks like a placeholder (a display
/// name of "{Code}", say) stays text. The HTML version keeps SHIP's layout: paragraphs at blank lines, line breaks kept, a
/// highlighted value (a code) alone in its paragraph shown large, and every character of text and values HTML-encoded.
/// </summary>
public static partial class MailTemplateText
{
    /// <summary>The style of SHIP's emails, around the whole message.</summary>
    public const string Style = "font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:15px;color:#0f172a;max-width:520px";

    /// <summary>The style of a code (or username) alone in its paragraph.</summary>
    public const string HighlightStyle = "font-size:28px;font-weight:700;letter-spacing:6px;font-family:Consolas,monospace;margin:24px 0";

    /// <summary>The style of a link shown as a button.</summary>
    public const string ButtonStyle = "background:#2563eb;color:#ffffff;padding:12px 20px;border-radius:6px;text-decoration:none;font-weight:600";

    /// <summary>Why <paramref name="subject"/> can't be used for <paramref name="template"/>, or null. Empty means SHIP's default.</summary>
    public static string? SubjectProblem(MailTemplate template, string? subject)
    {
        ArgumentNullException.ThrowIfNull(template);
        if (string.IsNullOrWhiteSpace(subject))
        {
            return null;
        }

        if (subject.Length > MailTemplates.MaxSubjectLength)
        {
            return $"Use at most {MailTemplates.MaxSubjectLength} characters.";
        }

        if (subject.Any(char.IsControl))
        {
            return "Use one line, without special characters.";
        }

        if (PlaceholderProblem(template, subject) is { } problem)
        {
            return problem;
        }

        return Placeholder().Matches(subject).Select(match => template.Find(match.Groups[1].Value)).FirstOrDefault(placeholder => placeholder?.Secret == true) is { } secret
            ? $"{secret.Token} can't go in the subject: mail apps show subjects on lock screens and in notifications."
            : null;
    }

    /// <summary>Why <paramref name="body"/> can't be used for <paramref name="template"/>, or null. Empty means SHIP's default.</summary>
    public static string? BodyProblem(MailTemplate template, string? body)
    {
        ArgumentNullException.ThrowIfNull(template);
        if (string.IsNullOrWhiteSpace(body))
        {
            return null;
        }

        if (body.Length > MailTemplates.MaxBodyLength)
        {
            return $"Use at most {MailTemplates.MaxBodyLength} characters.";
        }

        if (body.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t')))
        {
            return "Remove the special characters.";
        }

        if (PlaceholderProblem(template, body) is { } problem)
        {
            return problem;
        }

        var used = Placeholder().Matches(body).Select(match => match.Groups[1].Value).ToHashSet(StringComparer.Ordinal);
        return template.Required.FirstOrDefault(name => !used.Contains(name)) is { } missing
            ? $"This email has to include {{{missing}}}."
            : null;
    }

    /// <summary>The placeholders <paramref name="text"/> uses, in order, each once.</summary>
    public static IReadOnlyList<string> PlaceholdersIn(string? text) =>
        string.IsNullOrEmpty(text) ? [] : [.. Placeholder().Matches(text).Select(match => match.Groups[1].Value).Distinct(StringComparer.Ordinal)];

    /// <summary>
    /// The email as sent: <paramref name="subject"/> and <paramref name="body"/> (SHIP's defaults when empty) with every
    /// placeholder filled in from <paramref name="values"/> (missing ones are left empty). Callers check the wording first
    /// (<see cref="SubjectProblem"/>, <see cref="BodyProblem"/>).
    /// </summary>
    public static RenderedMail Render(MailTemplate template, string? subject, string? body, IReadOnlyDictionary<string, string?> values)
    {
        ArgumentNullException.ThrowIfNull(template);
        ArgumentNullException.ThrowIfNull(values);
        var renderedSubject = OneLine(Fill(string.IsNullOrWhiteSpace(subject) ? template.DefaultSubject : subject, values));
        if (renderedSubject.Length == 0)
        {
            renderedSubject = OneLine(Fill(template.DefaultSubject, values));
        }

        var source = (string.IsNullOrWhiteSpace(body) ? template.DefaultBody : body).Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        var text = new StringBuilder();
        var html = new StringBuilder($"<div style=\"{Style}\">");
        foreach (var paragraph in Paragraph().Split(source).Select(part => part.Trim('\n')).Where(part => !string.IsNullOrWhiteSpace(part)))
        {
            var lines = paragraph.Split('\n');
            var filled = string.Join('\n', lines.Select(line => Fill(line, values).TrimEnd()));
            if (string.IsNullOrWhiteSpace(filled))
            {
                // A paragraph of placeholders with nothing in them this time (no contact line, say) isn't sent at all.
                continue;
            }

            if (text.Length > 0)
            {
                text.Append("\n\n");
            }

            if (Placeholder().Match(paragraph.Trim()) is { Success: true } alone && alone.Length == paragraph.Trim().Length &&
                template.Find(alone.Groups[1].Value) is { } standalone && (standalone.Highlight || standalone.ButtonText is not null))
            {
                var value = Value(values, standalone.Name);
                if (!standalone.Highlight && IsWebAddress(value))
                {
                    // The plain text version says what the button would have: a bare link means nothing on its own.
                    text.Append(standalone.ButtonText).Append(":\n");
                }

                text.Append("    ").Append(value);
                if (standalone.Highlight)
                {
                    html.Append($"<p style=\"{HighlightStyle}\">").Append(WebUtility.HtmlEncode(value)).Append("</p>");
                }
                else
                {
                    html.Append("<p style=\"margin:24px 0\">").Append(IsWebAddress(value)
                        ? $"<a href=\"{WebUtility.HtmlEncode(value)}\" style=\"{ButtonStyle}\">{WebUtility.HtmlEncode(standalone.ButtonText)}</a>"
                        : WebUtility.HtmlEncode(value)).Append("</p>");
                }

                continue;
            }

            text.Append(filled);
            html.Append("<p>").AppendJoin("<br>", lines.Select(line => FillHtml(template, line, values).TrimEnd())).Append("</p>");
        }

        return new RenderedMail(renderedSubject, text.Append('\n').ToString(), html.Append("</div>").ToString());
    }

    private static string? PlaceholderProblem(MailTemplate template, string text)
    {
        var rest = new StringBuilder();
        var position = 0;
        foreach (Match match in Placeholder().Matches(text))
        {
            if (template.Find(match.Groups[1].Value) is null)
            {
                return $"{{{match.Groups[1].Value}}} isn't a placeholder this email can use. Use {string.Join(", ", template.Placeholders.Select(placeholder => placeholder.Token))}.";
            }

            rest.Append(text, position, match.Index - position);
            position = match.Index + match.Length;
        }

        rest.Append(text, position, text.Length - position);
        return rest.ToString().AsSpan().IndexOfAny('{', '}') >= 0
            ? $"Braces are only for placeholders, for example {template.Placeholders[0].Token}."
            : null;
    }

    private static string Value(IReadOnlyDictionary<string, string?> values, string name) =>
        values.TryGetValue(name, out var value) && value is not null ? value : string.Empty;

    private static string Fill(string text, IReadOnlyDictionary<string, string?> values) =>
        Placeholder().Replace(text, match => Value(values, match.Groups[1].Value));

    // Text and values are encoded separately, in one pass, so nothing in either can turn into markup or another placeholder.
    // Only link placeholders become links, and only when their value is an http or https address.
    private static string FillHtml(MailTemplate template, string text, IReadOnlyDictionary<string, string?> values)
    {
        var html = new StringBuilder();
        var position = 0;
        foreach (Match match in Placeholder().Matches(text))
        {
            var value = WebUtility.HtmlEncode(Value(values, match.Groups[1].Value));
            html.Append(WebUtility.HtmlEncode(text[position..match.Index]))
                .Append(template.Find(match.Groups[1].Value) is { Link: true } && IsWebAddress(Value(values, match.Groups[1].Value)) ? $"<a href=\"{value}\">{value}</a>" : value);
            position = match.Index + match.Length;
        }

        return html.Append(WebUtility.HtmlEncode(text[position..])).ToString();
    }

    private static bool IsWebAddress(string value) =>
        !value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) && Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme is "https" or "http";

    // Subjects are one header line: line breaks or other control characters in a value (a display name, say) become spaces.
    private static string OneLine(string text) => Spaces().Replace(new string([.. text.Select(c => char.IsControl(c) ? ' ' : c)]), " ").Trim();

    [GeneratedRegex(@"\{([A-Za-z]+)\}", RegexOptions.CultureInvariant)]
    private static partial Regex Placeholder();

    [GeneratedRegex(@"\n[ \t]*\n", RegexOptions.CultureInvariant)]
    private static partial Regex Paragraph();

    [GeneratedRegex(@"\s{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex Spaces();
}

