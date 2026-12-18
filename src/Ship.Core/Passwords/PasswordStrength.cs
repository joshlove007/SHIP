using System.Buffers;

namespace Ship.Core.Passwords;

/// <summary>How hard a password is to guess, as <see cref="PasswordStrength.Estimate"/> sees it.</summary>
/// <param name="Score">0 (very weak) to 4 (strong), on zxcvbn's scale: fewer than 10^3, 10^6, 10^8 or 10^10 guesses, or more.</param>
/// <param name="Log10Guesses">The estimated number of guesses, as a power of ten.</param>
/// <param name="Warning">What makes it weak, for the person choosing it; null when the score is 3 or more.</param>
/// <param name="Suggestion">How to make it stronger; null when the score is 3 or more.</param>
public sealed record PasswordStrengthResult(int Score, double Log10Guesses, string? Warning, string? Suggestion)
{
    /// <summary>Never prints anything derived from the password beyond its score.</summary>
    public override string ToString() => $"{nameof(PasswordStrengthResult)} {{ Score = {Score} }}";
}

/// <summary>
/// A compact password strength estimator in the style of Dropbox's zxcvbn: it finds the patterns an attacker tries first
/// (common passwords and words, the person's own names, keyboard walks, repeats, sequences, years and dates, with
/// look-alike characters and capitals), estimates the guesses each needs, and picks the cheapest way to cover the whole
/// password. Its word lists are short on purpose (the breached-password check covers real leaked passwords); everything it
/// doesn't recognize counts as random characters. The portal shows it as guidance and the broker can require a minimum.
/// Both run the same code, so they agree.
/// </summary>
public static class PasswordStrength
{
    /// <summary>
    /// Only this many characters are examined, which keeps the estimate quick for very long passwords. The rest add nothing:
    /// counting them as random would rate a short start followed by one character repeated as strong, and any password
    /// whose first 100 characters aren't already strong is a pattern anyway.
    /// </summary>
    public const int MaxScoredLength = 100;

    /// <summary>The labels for scores 0 to 4.</summary>
    public static IReadOnlyList<string> Labels { get; } = ["Very weak", "Weak", "Fair", "Good", "Strong"];

    private const double BruteforceCardinality = 10;
    private const double MinSubmatchGuessesSingleChar = 10;
    private const double MinSubmatchGuessesMultiChar = 50;
    private const double MinYearSpace = 20;
    private const double Log10MinGuessesBeforeGrowingSequence = 4; // 10,000
    private static readonly SearchValues<char> Digits = SearchValues.Create("0123456789");

    // Score thresholds, as powers of ten: zxcvbn's 10^3 + 5, 10^6 + 5, 10^8 + 5 and 10^10 + 5 guesses.
    private static readonly double[] Thresholds = [Math.Log10(1e3 + 5), Math.Log10(1e6 + 5), Math.Log10(1e8 + 5), Math.Log10(1e10 + 5)];

    private static readonly Dictionary<char, char[]> LookAlikes = new()
    {
        ['4'] = ['a'],
        ['@'] = ['a'],
        ['8'] = ['b'],
        ['('] = ['c'],
        ['{'] = ['c'],
        ['['] = ['c'],
        ['<'] = ['c'],
        ['3'] = ['e'],
        ['6'] = ['g'],
        ['9'] = ['g'],
        ['1'] = ['i', 'l'],
        ['!'] = ['i'],
        ['|'] = ['i', 'l'],
        ['7'] = ['l', 't'],
        ['0'] = ['o'],
        ['$'] = ['s'],
        ['5'] = ['s'],
        ['+'] = ['t'],
        ['%'] = ['x'],
        ['2'] = ['z'],
    };

    private enum Pattern
    {
        Bruteforce,
        Dictionary,
        Spatial,
        Repeat,
        Sequence,
        Year,
        Date,
    }

    private enum Source
    {
        CommonPassword,
        Word,
        UserInput,
    }

    private sealed record Match(int Start, int End, Pattern Pattern, double Log10Guesses, Source Source = Source.Word, bool Reversed = false, bool LookAlike = false)
    {
        public int Length => End - Start + 1;
    }

    /// <summary>The label for a score, "Very weak" to "Strong".</summary>
    public static string Label(int score) => Labels[Math.Clamp(score, 0, Labels.Count - 1)];

    /// <summary>Estimates how hard <paramref name="password"/> is to guess.</summary>
    /// <param name="userInputs">Words an attacker would try first for this person: their usernames and names.</param>
    /// <param name="referenceYear">The current year, for judging years and dates; defaults to now.</param>
    public static PasswordStrengthResult Estimate(string? password, IEnumerable<string?>? userInputs = null, int? referenceYear = null)
    {
        password ??= string.Empty;
        var year = referenceYear ?? DateTime.UtcNow.Year;
        var scored = password.Length > MaxScoredLength ? password[..MaxScoredLength] : password;
        var inputs = BuildUserInputs(userInputs);
        var (log10, sequence) = MostGuessable(scored, inputs, year, depth: 0);
        var score = Thresholds.Count(threshold => log10 >= threshold);
        var (warning, suggestion) = score >= 3 ? (null, null) : Feedback(sequence, password.Length);
        return new PasswordStrengthResult(score, log10, warning, suggestion);
    }

    private static Dictionary<string, int> BuildUserInputs(IEnumerable<string?>? userInputs)
    {
        var ranked = new Dictionary<string, int>(StringComparer.Ordinal);
        if (userInputs is null)
        {
            return ranked;
        }

        foreach (var part in PasswordWords.NameParts([.. userInputs]))
        {
            ranked.TryAdd(part, ranked.Count + 1);
        }

        return ranked;
    }

    private static (double Log10Guesses, IReadOnlyList<Match> Sequence) MostGuessable(string password, Dictionary<string, int> userInputs, int year, int depth)
    {
        var n = password.Length;
        if (n == 0)
        {
            return (0, []);
        }

        var matches = FindMatches(password, userInputs, year, depth);
        var byEnd = new List<Match>[n];
        for (var k = 0; k < n; k++)
        {
            byEnd[k] = [];
        }

        foreach (var match in matches)
        {
            byEnd[match.End].Add(match);
        }

        // optimal[k][l]: the best way to cover password[0..k] with exactly l matches: (match ending at k, log10 product, log10 total).
        var best = new Dictionary<int, (Match Match, double Pi, double G)>[n];
        for (var k = 0; k < n; k++)
        {
            best[k] = [];
        }

        void Update(Match match, int l)
        {
            var k = match.End;
            var pi = MatchGuesses(match, n);
            if (l > 1)
            {
                pi += best[match.Start - 1][l - 1].Pi;
            }

            // zxcvbn: l! * product of guesses + 10000^(l - 1), as powers of ten.
            var g = LogAdd(Log10Factorial(l) + pi, Log10MinGuessesBeforeGrowingSequence * (l - 1));
            foreach (var (otherL, other) in best[k])
            {
                if (otherL <= l && other.G <= g)
                {
                    return;
                }
            }

            best[k][l] = (match, pi, g);
        }

        for (var k = 0; k < n; k++)
        {
            foreach (var match in byEnd[k])
            {
                if (match.Start > 0)
                {
                    foreach (var l in best[match.Start - 1].Keys.ToList())
                    {
                        Update(match, l + 1);
                    }
                }
                else
                {
                    Update(match, 1);
                }
            }

            // Random characters from position i to k, after any non-random way to cover what comes before.
            Update(Bruteforce(0, k), 1);
            for (var i = 1; i <= k; i++)
            {
                foreach (var (l, previous) in best[i - 1].ToList())
                {
                    if (previous.Match.Pattern != Pattern.Bruteforce)
                    {
                        Update(Bruteforce(i, k), l + 1);
                    }
                }
            }
        }

        var (bestL, bestEntry) = best[n - 1].MinBy(entry => entry.Value.G);
        var sequence = new List<Match>();
        var end = n - 1;
        var count = bestL;
        while (end >= 0 && count > 0)
        {
            var match = best[end][count].Match;
            sequence.Insert(0, match);
            end = match.Start - 1;
            count--;
        }

        return (bestEntry.G, sequence);
    }

    private static Match Bruteforce(int start, int end) =>
        new(start, end, Pattern.Bruteforce, (end - start + 1) * Math.Log10(BruteforceCardinality));

    private static double MatchGuesses(Match match, int passwordLength)
    {
        if (match.Pattern == Pattern.Bruteforce)
        {
            var minimum = match.Length == 1 ? MinSubmatchGuessesSingleChar + 1 : MinSubmatchGuessesMultiChar + 1;
            return Math.Max(match.Log10Guesses, Math.Log10(minimum));
        }

        // A pattern covering only part of the password counts for at least a few guesses.
        var floor = match.Length == passwordLength ? 0 : Math.Log10(match.Length == 1 ? MinSubmatchGuessesSingleChar : MinSubmatchGuessesMultiChar);
        return Math.Max(match.Log10Guesses, floor);
    }

    private static List<Match> FindMatches(string password, Dictionary<string, int> userInputs, int year, int depth)
    {
        var matches = new List<Match>();
        DictionaryMatches(password, userInputs, matches);
        SpatialMatches(password, matches);
        RepeatMatches(password, userInputs, year, depth, matches);
        SequenceMatches(password, matches);
        YearMatches(password, year, matches);
        DateMatches(password, year, matches);
        return matches;
    }

    private static void DictionaryMatches(string password, Dictionary<string, int> userInputs, List<Match> matches)
    {
        var n = password.Length;
        var lower = password.ToLowerInvariant();
        var reversed = new string([.. lower.Reverse()]);
        for (var i = 0; i < n; i++)
        {
            for (var j = i + 2; j < n && j - i < PasswordWordLists.LongestWord; j++)
            {
                var word = lower.Substring(i, j - i + 1);
                var original = password.Substring(i, j - i + 1);
                if (Lookup(word, userInputs) is { } plain)
                {
                    matches.Add(new Match(i, j, Pattern.Dictionary, Math.Log10(plain.Rank) + UppercaseVariations(original), plain.Source));
                }

                // The same letters backwards (drowssap), counted from the end so the positions are the password's.
                var backwards = reversed.Substring(n - 1 - j, j - i + 1);
                if (Lookup(backwards, userInputs) is { } back && !string.Equals(backwards, word, StringComparison.Ordinal))
                {
                    matches.Add(new Match(i, j, Pattern.Dictionary, Math.Log10(back.Rank) + UppercaseVariations(original) + Math.Log10(2), back.Source, Reversed: true));
                }

                foreach (var (alike, substitutions) in LookAlikeVariants(word))
                {
                    if (Lookup(alike, userInputs) is { } found)
                    {
                        matches.Add(new Match(
                            i, j, Pattern.Dictionary, Math.Log10(found.Rank) + UppercaseVariations(original) + LookAlikeVariations(alike, word, substitutions),
                            found.Source, LookAlike: true));
                    }
                }
            }
        }
    }

    private static (int Rank, Source Source)? Lookup(string word, Dictionary<string, int> userInputs)
    {
        if (userInputs.TryGetValue(word, out var input))
        {
            return (input, Source.UserInput);
        }

        if (PasswordWordLists.CommonPasswords.TryGetValue(word, out var common))
        {
            return (common, Source.CommonPassword);
        }

        return PasswordWordLists.Words.TryGetValue(word, out var rank) ? (rank, Source.Word) : null;
    }

    // Each way of reading the look-alike characters in a lowercase word as letters (1 can be i or l). At most a few dozen.
    private static List<(string Word, int Substitutions)> LookAlikeVariants(string word)
    {
        var variants = new List<(string, int)>();
        if (!word.Any(LookAlikes.ContainsKey))
        {
            return variants;
        }

        var current = new List<(char[] Chars, int Subs)> { (word.ToCharArray(), 0) };
        for (var i = 0; i < word.Length && current.Count <= 16; i++)
        {
            if (!LookAlikes.TryGetValue(word[i], out var letters))
            {
                continue;
            }

            var next = new List<(char[], int)>();
            foreach (var (chars, subs) in current)
            {
                next.Add((chars, subs));
                foreach (var letter in letters)
                {
                    var copy = (char[])chars.Clone();
                    copy[i] = letter;
                    next.Add((copy, subs + 1));
                }
            }

            current = next;
        }

        foreach (var (chars, subs) in current)
        {
            if (subs > 0)
            {
                variants.Add((new string(chars), subs));
            }
        }

        return variants;
    }

    private static double UppercaseVariations(string word)
    {
        var upper = word.Count(char.IsUpper);
        var lower = word.Count(char.IsLower);
        if (upper == 0)
        {
            return 0;
        }

        // Capital first or last letter, or all capitals: only twice the guesses.
        var allUpper = lower == 0;
        var firstOnly = upper == 1 && char.IsUpper(word.First(char.IsLetter));
        var lastOnly = upper == 1 && char.IsUpper(word.Last(char.IsLetter));
        if (allUpper || firstOnly || lastOnly)
        {
            return Math.Log10(2);
        }

        double variations = 0;
        for (var i = 1; i <= Math.Min(upper, lower); i++)
        {
            variations += Choose(upper + lower, i);
        }

        return Math.Log10(Math.Max(variations, 1));
    }

    private static double LookAlikeVariations(string letters, string original, int substitutions)
    {
        double total = 0;
        foreach (var letter in letters.Where((c, i) => c != original[i]).Distinct())
        {
            var subbed = letters.Where((c, i) => c == letter && original[i] != letter).Count();
            var unsubbed = original.Count(c => c == letter);
            if (subbed == 0 || unsubbed == 0)
            {
                total += Math.Log10(2);
                continue;
            }

            double possibilities = 0;
            for (var i = 1; i <= Math.Min(subbed, unsubbed); i++)
            {
                possibilities += Choose(subbed + unsubbed, i);
            }

            total += Math.Log10(Math.Max(possibilities, 2));
        }

        return substitutions == 0 ? 0 : Math.Max(total, Math.Log10(2));
    }

    private static void SpatialMatches(string password, List<Match> matches)
    {
        var n = password.Length;
        var i = 0;
        while (i < n - 1)
        {
            var j = i + 1;
            var lastDirection = -1;
            var turns = 0;
            var shifted = Keyboard.IsShifted(password[i]) ? 1 : 0;
            while (j < n && Keyboard.Direction(password[j - 1], password[j]) is { } direction)
            {
                if (direction != lastDirection)
                {
                    turns++;
                    lastDirection = direction;
                }

                if (Keyboard.IsShifted(password[j]))
                {
                    shifted++;
                }

                j++;
            }

            if (j - i > 2)
            {
                matches.Add(new Match(i, j - 1, Pattern.Spatial, SpatialGuesses(j - i, turns, shifted)));
            }

            i = j;
        }
    }

    private static double SpatialGuesses(int length, int turns, int shifted)
    {
        double guesses = 0;
        for (var i = 2; i <= length; i++)
        {
            for (var j = 1; j <= Math.Min(turns, i - 1); j++)
            {
                guesses += Choose(i - 1, j - 1) * Keyboard.StartingPositions * Math.Pow(Keyboard.AverageDegree, j);
            }
        }

        var log10 = Math.Log10(Math.Max(guesses, 1));
        if (shifted > 0)
        {
            var unshifted = length - shifted;
            if (unshifted == 0)
            {
                log10 += Math.Log10(2);
            }
            else
            {
                double variations = 0;
                for (var i = 1; i <= Math.Min(shifted, unshifted); i++)
                {
                    variations += Choose(shifted + unshifted, i);
                }

                log10 += Math.Log10(Math.Max(variations, 1));
            }
        }

        return log10;
    }

    private static void RepeatMatches(string password, Dictionary<string, int> userInputs, int year, int depth, List<Match> matches)
    {
        var n = password.Length;
        var i = 0;
        while (i < n - 1)
        {
            // The repeat starting here that covers the most characters, with the shortest base for a tie.
            (int Base, int Count) found = (0, 0);
            for (var baseLength = 1; i + (2 * baseLength) <= n; baseLength++)
            {
                var count = 1;
                while (i + ((count + 1) * baseLength) <= n &&
                       string.CompareOrdinal(password, i, password, i + (count * baseLength), baseLength) == 0)
                {
                    count++;
                }

                if (count >= 2 && baseLength * count > found.Base * found.Count)
                {
                    found = (baseLength, count);
                }
            }

            if (found.Count < 2)
            {
                i++;
                continue;
            }

            var baseToken = password.Substring(i, found.Base);
            var baseGuesses = depth < 2 ? MostGuessable(baseToken, userInputs, year, depth + 1).Log10Guesses : baseToken.Length * Math.Log10(BruteforceCardinality);
            var end = i + (found.Base * found.Count) - 1;
            matches.Add(new Match(i, end, Pattern.Repeat, baseGuesses + Math.Log10(found.Count)));
            i = end + 1;
        }
    }

    private static void SequenceMatches(string password, List<Match> matches)
    {
        // As zxcvbn: runs where each character is the same small step from the one before (abc, 7531, ACEG).
        const int maxDelta = 5;
        var n = password.Length;
        if (n < 2)
        {
            return;
        }

        void Add(int start, int end, int delta)
        {
            if ((end - start > 1 || Math.Abs(delta) == 1) && delta != 0 && Math.Abs(delta) <= maxDelta)
            {
                var first = password[start];
                double baseGuesses = "aAzZ019".Contains(first, StringComparison.Ordinal) ? 4 : char.IsAsciiDigit(first) ? 10 : 26;
                if (delta < 0)
                {
                    baseGuesses *= 2;
                }

                matches.Add(new Match(start, end, Pattern.Sequence, Math.Log10(baseGuesses * (end - start + 1))));
            }
        }

        var i = 0;
        var lastDelta = password[1] - password[0];
        for (var k = 1; k < n; k++)
        {
            var delta = password[k] - password[k - 1];
            if (delta == lastDelta)
            {
                continue;
            }

            Add(i, k - 1, lastDelta);
            i = k - 1;
            lastDelta = delta;
        }

        Add(i, n - 1, lastDelta);
    }

    private static void YearMatches(string password, int year, List<Match> matches)
    {
        for (var i = 0; i + 4 <= password.Length; i++)
        {
            if (password.AsSpan(i, 2) is "19" or "20" && char.IsAsciiDigit(password[i + 2]) && char.IsAsciiDigit(password[i + 3]))
            {
                var found = int.Parse(password.AsSpan(i, 4), System.Globalization.CultureInfo.InvariantCulture);
                matches.Add(new Match(i, i + 3, Pattern.Year, Math.Log10(Math.Max(Math.Abs(found - year), MinYearSpace))));
            }
        }
    }

    private static void DateMatches(string password, int year, List<Match> matches)
    {
        var n = password.Length;
        for (var i = 0; i < n; i++)
        {
            for (var j = i + 3; j < n && j - i < 10; j++)
            {
                var token = password.AsSpan(i, j - i + 1);
                if (DateYear(token, year) is { } date)
                {
                    var guesses = Math.Log10(365 * Math.Max(Math.Abs(date.Year - year), MinYearSpace));
                    matches.Add(new Match(i, j, Pattern.Date, date.Separated ? guesses + Math.Log10(4) : guesses));
                }
            }
        }
    }

    // The year of a date written as digits (1231990, 19901231, 7/4/76), or null when it isn't one.
    private static (int Year, bool Separated)? DateYear(ReadOnlySpan<char> token, int referenceYear)
    {
        var parts = new List<int>(3);
        var separated = false;
        if (token.ContainsAnyExcept(Digits))
        {
            var separator = token.IndexOfAnyExcept(Digits);
            if (separator < 1 || !" /\\_.-".Contains(token[separator], StringComparison.Ordinal))
            {
                return null;
            }

            var sep = token[separator];
            foreach (var range in token.Split(sep))
            {
                var part = token[range];
                if (part.Length is 0 or > 4 || part.ContainsAnyExcept(Digits))
                {
                    return null;
                }

                parts.Add(int.Parse(part, System.Globalization.CultureInfo.InvariantCulture));
            }

            if (parts.Count != 3 || token.Length > 10)
            {
                return null;
            }

            separated = true;
            return Interpret(parts, referenceYear) is { } y ? (y, separated) : null;
        }

        if (token.Length is < 4 or > 8)
        {
            return null;
        }

        int? bestYear = null;
        for (var a = 1; a < token.Length - 1; a++)
        {
            for (var b = a + 1; b < token.Length; b++)
            {
                if (a > 4 || b - a > 4 || token.Length - b > 4)
                {
                    continue;
                }

                var candidate = Interpret(
                    [
                        int.Parse(token[..a], System.Globalization.CultureInfo.InvariantCulture),
                        int.Parse(token[a..b], System.Globalization.CultureInfo.InvariantCulture),
                        int.Parse(token[b..], System.Globalization.CultureInfo.InvariantCulture),
                    ],
                    referenceYear);
                if (candidate is { } y && (bestYear is null || Math.Abs(y - referenceYear) < Math.Abs(bestYear.Value - referenceYear)))
                {
                    bestYear = y;
                }
            }
        }

        return bestYear is { } best ? (best, separated) : null;
    }

    // Year first or last, with the other two a valid day and month either way round.
    private static int? Interpret(List<int> parts, int referenceYear)
    {
        int? Year(int value) => value switch
        {
            >= 1000 and <= 2050 => value,
            >= 0 and <= 99 => value > 50 ? 1900 + value : 2000 + value,
            _ => null,
        };

        bool DayMonth(int x, int y) => (x is >= 1 and <= 31 && y is >= 1 and <= 12) || (y is >= 1 and <= 31 && x is >= 1 and <= 12);

        int? best = null;
        if (Year(parts[2]) is { } last && DayMonth(parts[0], parts[1]))
        {
            best = last;
        }

        if (Year(parts[0]) is { } first && DayMonth(parts[1], parts[2]) &&
            (best is null || Math.Abs(first - referenceYear) < Math.Abs(best.Value - referenceYear)))
        {
            best = first;
        }

        return best;
    }

    private static (string? Warning, string? Suggestion) Feedback(IReadOnlyList<Match> sequence, int length)
    {
        const string AddWords = "Add another word or two. Uncommon words are better.";
        if (sequence.Count == 0 || length == 0)
        {
            return ("Choose a password.", "Use a few words, avoid common phrases.");
        }

        var longest = sequence.MaxBy(match => match.Length)!;
        var warning = longest.Pattern switch
        {
            Pattern.Dictionary when longest.Source == Source.UserInput => "Names and usernames are easy to guess.",
            Pattern.Dictionary when longest.Source == Source.CommonPassword => "This is a very common password.",
            Pattern.Dictionary when longest.Reversed => "Reversed words aren't much harder to guess.",
            Pattern.Dictionary when longest.LookAlike => "Swapping letters for look-alikes like @ for a doesn't help much.",
            Pattern.Dictionary => "A single word is easy to guess.",
            Pattern.Spatial => "Keyboard patterns like qwerty are easy to guess.",
            Pattern.Repeat => "Repeats like aaa or abcabc are easy to guess.",
            Pattern.Sequence => "Sequences like abc or 6543 are easy to guess.",
            Pattern.Year or Pattern.Date => "Dates and years are easy to guess.",
            _ => length < 12 ? "Short passwords are easy to guess." : null,
        };
        return (warning, AddWords);
    }

    private static double Choose(int n, int k)
    {
        if (k < 0 || k > n)
        {
            return 0;
        }

        double result = 1;
        for (var i = 1; i <= k; i++)
        {
            result = result * (n - k + i) / i;
        }

        return result;
    }

    private static double Log10Factorial(int n)
    {
        double total = 0;
        for (var i = 2; i <= n; i++)
        {
            total += Math.Log10(i);
        }

        return total;
    }

    // log10(10^a + 10^b) without overflowing.
    private static double LogAdd(double a, double b)
    {
        var (high, low) = a >= b ? (a, b) : (b, a);
        return high + Math.Log10(1 + Math.Pow(10, low - high));
    }

    /// <summary>A US keyboard, with each row half a key to the right of the one above it.</summary>
    private static class Keyboard
    {
        private static readonly string[] Rows = ["`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./"];
        private static readonly string[] ShiftedRows = ["~!@#$%^&*()_+", "QWERTYUIOP{}|", "ASDFGHJKL:\"", "ZXCVBNM<>?"];

        // Each key's row and position in half-key steps: row 0 starts at 0, each row below starts one half-key further right.
        private static readonly Dictionary<char, (int Row, int X)> Positions = BuildPositions();

        public static double StartingPositions { get; } = Positions.Count;

        public static double AverageDegree { get; } = Positions.Keys.Average(key => Positions.Keys.Count(other => Direction(key, other) is not null)) / 2;

        public static bool IsShifted(char c) => ShiftedRows.Any(row => row.Contains(c, StringComparison.Ordinal));

        /// <summary>0 to 5 for the six neighbors (left, right, up-left, up-right, down-left, down-right), or null.</summary>
        public static int? Direction(char from, char to)
        {
            if (!Positions.TryGetValue(from, out var a) || !Positions.TryGetValue(to, out var b))
            {
                return null;
            }

            return (b.Row - a.Row, b.X - a.X) switch
            {
                (0, -2) => 0,
                (0, 2) => 1,
                (-1, -1) => 2,
                (-1, 1) => 3,
                (1, -1) => 4,
                (1, 1) => 5,
                _ => null,
            };
        }

        private static Dictionary<char, (int, int)> BuildPositions()
        {
            var positions = new Dictionary<char, (int, int)>();
            for (var row = 0; row < Rows.Length; row++)
            {
                for (var key = 0; key < Rows[row].Length; key++)
                {
                    var x = (2 * key) + (row == 0 ? 0 : row + 2);
                    positions[Rows[row][key]] = (row, x);
                    positions[ShiftedRows[row][key]] = (row, x);
                }
            }

            return positions;
        }
    }
}
