using Ship.Core.Passwords;

namespace Ship.Tests.Passwords;

public class PasswordStrengthTests
{
    private static readonly string[] Josh = ["josh.lovelace", "Josh Lovelace"];

    [Theory]
    [InlineData("password")]
    [InlineData("P@ssw0rd!")]
    [InlineData("qwerty123")]
    [InlineData("1qaz2wsx3edc")]
    [InlineData("aaaaaaaaaaaa")]
    [InlineData("abcabcabcabc")]
    [InlineData("drowssap")]
    [InlineData("19901231")]
    [InlineData("iloveyou!")]
    public void Common_passwords_and_patterns_score_weak_with_a_reason(string password)
    {
        var result = PasswordStrength.Estimate(password, referenceYear: 2026);

        Assert.True(result.Score <= 1, $"{password} scored {result.Score}");
        Assert.NotNull(result.Warning);
        Assert.NotNull(result.Suggestion);
    }

    [Theory]
    [InlineData("correct horse battery staple")]
    [InlineData("Zebra-Lamp-Cactus-Ferry")]
    [InlineData("kQ7#pX2!vL9@")]
    public void Long_passphrases_and_random_passwords_score_strong(string password)
    {
        var result = PasswordStrength.Estimate(password, referenceYear: 2026);

        Assert.Equal(4, result.Score);
        Assert.Null(result.Warning);
    }

    [Fact]
    public void The_persons_own_names_count_as_easy_words()
    {
        var stranger = PasswordStrength.Estimate("Lovelace!2", referenceYear: 2026);
        var own = PasswordStrength.Estimate("Lovelace!2", Josh, 2026);

        Assert.True(own.Log10Guesses < stranger.Log10Guesses - 3, $"{own.Log10Guesses} vs {stranger.Log10Guesses}");
        Assert.Equal("Names and usernames are easy to guess.", own.Warning);
    }

    [Fact]
    public void Very_long_passwords_are_scored_quickly_and_never_printed()
    {
        var password = string.Concat(Enumerable.Repeat("p4ss|w0rd1!", 40));
        var examined = password[..PasswordStrength.MaxScoredLength];
        // The first estimate loads the word lists; that isn't what's measured.
        _ = PasswordStrength.Estimate(examined);

        var result = PasswordStrength.Estimate(password);

        // Measured against the characters that are examined anyway (the fastest of a few tries each, so a busy machine
        // doesn't decide): scoring every character instead would take many times longer.
        var longest = Fastest(password);
        var baseline = Fastest(examined);
        Assert.True(longest < (baseline * 3) + TimeSpan.FromMilliseconds(200), $"took {longest} against {baseline}");
        Assert.DoesNotContain("w0rd", result.ToString(), StringComparison.Ordinal);

        static TimeSpan Fastest(string password)
        {
            var fastest = TimeSpan.MaxValue;
            for (var i = 0; i < 5; i++)
            {
                var started = System.Diagnostics.Stopwatch.StartNew();
                _ = PasswordStrength.Estimate(password);
                fastest = started.Elapsed < fastest ? started.Elapsed : fastest;
            }

            return fastest;
        }
    }

    [Fact]
    public void Characters_past_the_examined_ones_add_no_strength()
    {
        var padded = PasswordStrength.Estimate("A1!" + new string('a', 120), referenceYear: 2026);
        var examined = PasswordStrength.Estimate("A1!" + new string('a', PasswordStrength.MaxScoredLength - 3), referenceYear: 2026);

        Assert.True(padded.Score < 3, $"scored {padded.Score}");
        Assert.Equal(examined.Log10Guesses, padded.Log10Guesses);
    }

    [Theory]
    [InlineData("C0nt0s0-rocks", "contoso", true)]
    [InlineData("I like WIDGET-pro", "widget pro", false)]
    [InlineData("IlikeWidg3tPr0", "widget pro", true)]
    [InlineData("L0v3la(3!", "lovelace", true)]
    [InlineData("Con-toso", "contoso", false)]
    [InlineData("anything", "ab", false)]
    public void Words_are_found_ignoring_case_spaces_in_the_word_and_look_alikes(string password, string word, bool expected)
    {
        Assert.Equal(expected, PasswordWords.Contains(password, word));
    }

    [Theory]
    [InlineData("Summer2025!", true)]
    [InlineData("winter-24", true)]
    [InlineData("2026January", true)]
    [InlineData("5umm3r_99", true)]
    [InlineData("Summertime", false)]
    [InlineData("Summer12345", false)]
    [InlineData("Springfield1999", false)]
    public void Seasons_and_months_with_a_year_are_spotted(string password, bool expected)
    {
        Assert.Equal(expected, PasswordWords.ContainsSeasonAndYear(password));
    }

    [Theory]
    [InlineData("", 0)]
    [InlineData("a1b2c3", 1)]
    [InlineData("xAAAAy", 4)]
    [InlineData("pass1234word", 4)]
    [InlineData("zyxw-9", 4)]
    [InlineData("abd", 2)]
    [InlineData("9:;", 1)]
    public void The_longest_run_counts_repeated_and_consecutive_characters(string password, int expected)
    {
        Assert.Equal(expected, PasswordWords.LongestRun(password));
    }

    [Fact]
    public void Name_parts_split_like_windows_and_skip_short_ones()
    {
        var parts = PasswordWords.NameParts("jo.lo", "Jo M. Lovelace-Smith", null);

        Assert.Equal(["jo.lo", "jom.lovelace-smith", "lovelace", "smith"], parts.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Suggested_passphrases_hold_enough_for_offline_attacks_and_pass_the_password_rules()
    {
        // At least 45 bits: the words picked (none twice) and a number from 10 to 99.
        var words = Passphrase.Vocabulary.Count;
        var bits = Enumerable.Range(0, Passphrase.Words).Sum(i => Math.Log2(words - i)) + Math.Log2(90);
        Assert.True(bits >= 45, $"{bits:0.0} bits");
        Assert.Equal(words, Passphrase.Vocabulary.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(Passphrase.Vocabulary, word =>
        {
            Assert.Matches("^[a-z]{3,5}$", word);
            Assert.False(PasswordWords.ContainsSeasonAndYear(word + "-47"), word);
        });

        var parts = Passphrase.Generate().Split('-');
        Assert.Equal(Passphrase.Words + 1, parts.Length);
        Assert.Matches("^[1-9][0-9]$", parts[^1]);
    }
}
