using System.Globalization;
using System.Text;

namespace Ship.Broker.Core.Questions;

/// <summary>How answers are tidied up before they are hashed or compared.</summary>
public static class AnswerText
{
    /// <summary>
    /// SHIP's own rule: Unicode compatibility normalization (so full-width letters and ligatures match their plain forms),
    /// surrounding spaces removed, runs of spaces inside turned into one, and lower case when the set ignores case. "Elm
    /// Street", " elm  street " and "ELM STREET" are then the same answer.
    /// </summary>
    public static string Normalize(string answer, bool caseInsensitive)
    {
        ArgumentNullException.ThrowIfNull(answer);
        var builder = new StringBuilder(answer.Length);
        var space = false;
        foreach (var c in answer.Normalize(NormalizationForm.FormKC))
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                space = builder.Length > 0;
                continue;
            }

            if (space)
            {
                builder.Append(' ');
                space = false;
            }

            builder.Append(c);
        }

        var text = builder.ToString();
        return caseInsensitive ? text.ToLowerInvariant() : text;
    }

    /// <summary>
    /// What PWM does before ldapchai hashes an answer: Java's <c>String.trim()</c> on the form input (PWM's
    /// <c>security.input.trim</c>, on by default), then <c>String.toLowerCase()</c> when the set ignores case.
    /// </summary>
    public static string NormalizeLikePwm(string answer, bool caseInsensitive)
    {
        ArgumentNullException.ThrowIfNull(answer);
        var trimmed = JavaTrim(answer);
        return caseInsensitive ? JavaLower(trimmed) : trimmed;
    }

    /// <summary>Java's <c>String.trim()</c>: removes every character up to U+0020 at either end, and nothing else.</summary>
    internal static string JavaTrim(string text)
    {
        var start = 0;
        var end = text.Length;
        while (start < end && text[start] <= ' ')
        {
            start++;
        }

        while (end > start && text[end - 1] <= ' ')
        {
            end--;
        }

        return text[start..end];
    }

    /// <summary>
    /// Java's <c>String.toLowerCase()</c> outside Turkish and Lithuanian locales: the Unicode lower case of each character,
    /// plus the two context rules Java applies (capital I with dot becomes "i" and a combining dot; a capital sigma at the
    /// end of a word becomes a final sigma).
    /// </summary>
    internal static string JavaLower(string text)
    {
        var builder = new StringBuilder(text.Length);
        Span<char> chars = stackalloc char[2];
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '\u0130')
            {
                builder.Append("i\u0307");
            }
            else if (c == '\u03A3')
            {
                builder.Append(IsFinalSigma(text, i) ? '\u03C2' : '\u03C3');
            }
            else if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                var lower = Rune.ToLowerInvariant(new Rune(c, text[i + 1]));
                builder.Append(chars[..lower.EncodeToUtf16(chars)]);
                i++;
            }
            else
            {
                builder.Append(char.ToLowerInvariant(c));
            }
        }

        return builder.ToString();
    }

    // Unicode's Final_Sigma: a cased letter comes before it and none after it, skipping case-ignorable characters.
    private static bool IsFinalSigma(string text, int index)
    {
        var before = index - 1;
        while (before >= 0 && IsCaseIgnorable(text[before]))
        {
            before--;
        }

        if (before < 0 || !IsCased(text[before]))
        {
            return false;
        }

        var after = index + 1;
        while (after < text.Length && IsCaseIgnorable(text[after]))
        {
            after++;
        }

        return after >= text.Length || !IsCased(text[after]);
    }

    private static bool IsCased(char c) => char.IsUpper(c) || char.IsLower(c) || char.GetUnicodeCategory(c) == UnicodeCategory.TitlecaseLetter;

    private static bool IsCaseIgnorable(char c) =>
        c is '\'' or '.' or ':' or '\u00B7' or '\u2019' ||
        char.GetUnicodeCategory(c) is UnicodeCategory.NonSpacingMark or UnicodeCategory.EnclosingMark or UnicodeCategory.Format or
            UnicodeCategory.ModifierLetter or UnicodeCategory.ModifierSymbol;
}
