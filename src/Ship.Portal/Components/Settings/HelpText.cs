using System.Text.RegularExpressions;

namespace Ship.Portal.Components.Settings;

/// <summary>
/// Which help texts put their background behind "Learn more". Only the ones listed here: a text that warns of a risk, says
/// what turning something off does or what runs with the broker's own rights is always shown whole, and so is any text
/// nobody has looked at yet.
/// </summary>
internal static partial class HelpText
{
    /// <summary>How each text that may be cut begins. After the first sentence, each only explains.</summary>
    internal static readonly string[] Foldable =
    [
        "Never read or shown on the group, computer and OU pages",
        "Set on every object made from this template.",
        "Copied from the original user when an admin uses Copy",
        "Parents see My family:",
        "The History tab on object pages:",
        "Users and computers nobody signed in to for at least this many days.",
        "Export lists and query results as CSV or LDIF",
        "Attributes that change how an account signs in",
        "Lets this app read the people and groups it may see",
        "Lets admins create, change and delete fine-grained password policies",
        "When someone signed in changes their password, the checklist shows",
        "A link in security emails",
    ];

    public static (string First, string? More) Split(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (Foldable.Any(start => text.StartsWith(start, StringComparison.Ordinal)) && SentenceEnd().Match(text) is { Success: true } end)
        {
            return (text[..end.Index].TrimEnd(), text[end.Index..].TrimStart());
        }

        return (text, null);
    }

    // The space after a sentence's full stop or question mark, before the next one's capital or quote. Not after "e.g." or "i.e.".
    [GeneratedRegex(@"(?<=[.?!])(?<!\be\.g\.)(?<!\bi\.e\.)\s+(?=[A-Z""])")]
    private static partial Regex SentenceEnd();
}
