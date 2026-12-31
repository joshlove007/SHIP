using System.Text.RegularExpressions;

namespace Ship.Portal.Components.Settings;

/// <summary>Where a long help text is cut for "Learn more".</summary>
internal static partial class HelpText
{
    /// <summary>Texts up to this long are shown whole.</summary>
    public const int ShownWhole = 220;

    public static (string First, string? More) Split(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length > ShownWhole && SentenceEnd().Match(text) is { Success: true } end)
        {
            return (text[..end.Index].TrimEnd(), text[end.Index..].TrimStart());
        }

        return (text, null);
    }

    // The space after a sentence's full stop or question mark, before the next one's capital or quote. Not after "e.g." or "i.e.".
    [GeneratedRegex(@"(?<=[.?!])(?<!\be\.g\.)(?<!\bi\.e\.)\s+(?=[A-Z""])")]
    private static partial Regex SentenceEnd();
}
