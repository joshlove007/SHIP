namespace Ship.Core.Passwords;

/// <summary>
/// The text checks behind SHIP's password rules, shared by the portal's checklist and the broker, which enforces them:
/// words hidden in a password even when written with look-alikes (<c>P@55w0rd</c> contains "password"), names, seasons
/// with years, and runs of repeated or consecutive characters.
/// </summary>
public static class PasswordWords
{
    /// <summary>Names shorter than this are ignored, like Windows does with parts of the display name.</summary>
    public const int MinimumNameLength = 3;

    // Windows splits the display name on these characters.
    private static readonly char[] NameDelimiters = [',', '.', '-', '_', ' ', '#', '\t', '@'];

    // Characters people use in place of a letter. 1 and | can stand for i or l, 7 for t or l.
    private static readonly Dictionary<char, string> LookAlikes = new()
    {
        ['a'] = "4@",
        ['b'] = "8",
        ['c'] = "(<{[",
        ['e'] = "3",
        ['g'] = "69",
        ['i'] = "1!|",
        ['l'] = "1|7",
        ['o'] = "0",
        ['s'] = "$5",
        ['t'] = "7+",
        ['x'] = "%",
        ['z'] = "2",
    };

    private static readonly string[] Seasons =
    [
        "spring", "summer", "autumn", "fall", "winter",
        "january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december",
        "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "nov", "dec",
    ];

    private const string YearSeparators = " ._-!@#$*&+";

    /// <summary>
    /// The word as the checks compare it: lowercase, without spaces. Null when what's left is too short to check without
    /// refusing ordinary passwords.
    /// </summary>
    public static string? Normalize(string? word)
    {
        var text = new string((word ?? string.Empty).Where(c => !char.IsWhiteSpace(c)).ToArray()).ToLowerInvariant();
        return text.Length >= MinimumNameLength ? text : null;
    }

    /// <summary>Whether <paramref name="password"/> contains <paramref name="word"/>, ignoring case and look-alike characters.</summary>
    public static bool Contains(string password, string word)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (Normalize(word) is not { } target || target.Length > password.Length)
        {
            return false;
        }

        for (var start = 0; start + target.Length <= password.Length; start++)
        {
            if (MatchesAt(password, start, target))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The first of <paramref name="words"/> the password contains (see <see cref="Contains"/>), or null.</summary>
    public static string? FindAny(string password, IEnumerable<string?> words)
    {
        ArgumentNullException.ThrowIfNull(words);
        return words.OfType<string>().FirstOrDefault(word => Contains(password, word));
    }

    /// <summary>
    /// The parts of a person's names a password mustn't contain: each name whole (the username, for example) and its parts
    /// split the way Windows splits a display name, when they're at least <see cref="MinimumNameLength"/> characters.
    /// </summary>
    public static IReadOnlyList<string> NameParts(params string?[] names)
    {
        ArgumentNullException.ThrowIfNull(names);
        var parts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in names.OfType<string>())
        {
            if (Normalize(name) is { } whole)
            {
                parts.Add(whole);
            }

            foreach (var part in name.Split(NameDelimiters, StringSplitOptions.RemoveEmptyEntries))
            {
                if (Normalize(part) is { } normalized)
                {
                    parts.Add(normalized);
                }
            }
        }

        return [.. parts];
    }

    /// <summary>
    /// Whether the password contains a season or month followed or preceded by a year (Summer2025, fall-24, 2026Winter!),
    /// with or without look-alikes in the word.
    /// </summary>
    public static bool ContainsSeasonAndYear(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        foreach (var season in Seasons)
        {
            for (var start = 0; start + season.Length <= password.Length; start++)
            {
                if (MatchesAt(password, start, season) &&
                    (YearFollows(password, start + season.Length) || YearPrecedes(password, start)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// The longest run of the same character (aaaa) or of consecutive letters or digits, up or down (abcd, 4321), ignoring
    /// case.
    /// </summary>
    public static int LongestRun(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Length == 0)
        {
            return 0;
        }

        int longest = 1, same = 1, sequence = 1, step = 0;
        for (var i = 1; i < password.Length; i++)
        {
            var previous = char.ToLowerInvariant(password[i - 1]);
            var current = char.ToLowerInvariant(password[i]);
            same = current == previous ? same + 1 : 1;

            var delta = current - previous;
            if (delta is 1 or -1 && SameKind(previous, current))
            {
                sequence = delta == step ? sequence + 1 : 2;
                step = delta;
            }
            else
            {
                sequence = 1;
                step = 0;
            }

            longest = Math.Max(longest, Math.Max(same, sequence));
        }

        return longest;
    }

    private static bool SameKind(char a, char b) =>
        (char.IsAsciiDigit(a) && char.IsAsciiDigit(b)) || (char.IsAsciiLetterLower(a) && char.IsAsciiLetterLower(b));

    private static bool MatchesAt(string password, int start, string word)
    {
        for (var i = 0; i < word.Length; i++)
        {
            var actual = password[start + i];
            var expected = word[i];
            if (char.ToLowerInvariant(actual) != expected &&
                !(LookAlikes.TryGetValue(expected, out var alikes) && alikes.Contains(actual, StringComparison.Ordinal)))
            {
                return false;
            }
        }

        return true;
    }

    private static bool YearFollows(string password, int index)
    {
        var skipped = 0;
        while (index < password.Length && skipped < 2 && YearSeparators.Contains(password[index], StringComparison.Ordinal))
        {
            index++;
            skipped++;
        }

        var digits = 0;
        while (index + digits < password.Length && char.IsAsciiDigit(password[index + digits]))
        {
            digits++;
        }

        return digits == 2 || (digits == 4 && IsCenturyPrefix(password.AsSpan(index, 2)));
    }

    private static bool YearPrecedes(string password, int index)
    {
        var skipped = 0;
        while (index > 0 && skipped < 2 && YearSeparators.Contains(password[index - 1], StringComparison.Ordinal))
        {
            index--;
            skipped++;
        }

        var digits = 0;
        while (index - digits > 0 && char.IsAsciiDigit(password[index - digits - 1]))
        {
            digits++;
        }

        return digits == 2 || (digits == 4 && IsCenturyPrefix(password.AsSpan(index - 4, 2)));
    }

    private static bool IsCenturyPrefix(ReadOnlySpan<char> digits) => digits is "19" or "20";
}
