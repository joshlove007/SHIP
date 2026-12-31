using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Tests.Passwords;

public class PasswordRulesTests
{
    private static readonly PasswordPolicy Policy = new(10, true, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(90));

    [Theory]
    [InlineData("Short1!", false)]
    [InlineData("alllowercase1", false)]
    [InlineData("Lower-and-UPPER", true)]
    [InlineData("Correct-Horse-1", true)]
    [InlineData("密码密码密码密码abc1", true)]
    [InlineData("alllowercase1€", false)]
    [InlineData("alllowercase1££", false)]
    [InlineData("alllowercase1 x", false)]
    public void Length_and_character_categories_follow_the_windows_rules(string password, bool expected)
    {
        Assert.Equal(expected, PasswordRules.AllMet(PasswordRules.Evaluate(Policy, password, "someone", "Some One")));
    }

    [Theory]
    [InlineData("Jordan.Langley-2026!", "jordan.langley", "Jordan M. Langley", false)]
    [InlineData("Langley#Rules99", "jl", "Jordan M. Langley", false)]
    [InlineData("M-is-for-Mango-77", "jl", "Jordan M. Langley", true)]
    [InlineData("JLrocks-2026-yes", "jl", null, true)]
    public void Passwords_containing_the_username_or_name_parts_fail(string password, string sam, string? displayName, bool expected)
    {
        Assert.Equal(expected, PasswordRules.AllMet(PasswordRules.Evaluate(Policy, password, sam, displayName)));
    }

    [Fact]
    public void Without_complexity_only_length_is_checked()
    {
        var results = PasswordRules.Evaluate(Policy with { ComplexityRequired = false }, "aaaaaaaaaa", "aaa", null);

        Assert.Single(results);
        Assert.True(PasswordRules.AllMet(results));
    }

    [Fact]
    public void Generated_passwords_meet_the_domain_rules_and_differ_each_time()
    {
        var strict = new PasswordPolicy(20, true, 0, TimeSpan.Zero, null);

        var passwords = Enumerable.Range(0, 50).Select(_ => PasswordGenerator.Generate(strict, "ann", "Ann Example")).ToList();

        Assert.All(passwords, password =>
        {
            Assert.Equal(20, password.Length);
            Assert.True(PasswordRules.AllMet(PasswordRules.Evaluate(strict, password, "ann", "Ann Example")), password);
        });
        Assert.Equal(passwords.Count, passwords.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void The_name_rule_is_left_to_the_domain_controller_when_the_account_is_not_known()
    {
        var results = PasswordRules.Evaluate(Policy, "Jordan.Langley-2026!", null, null);

        Assert.DoesNotContain(results, result => result.Description.Contains("name", StringComparison.Ordinal));
    }

    private static readonly PasswordQualityRules Quality = new(
        MinimumLength: 14, MaxCharacterRun: 3, MinimumStrength: 3, RejectsAccountNames: true, RejectsSeasonsWithYears: true,
        ChecksBannedWords: true, ChecksBreaches: true, AdminResets: PasswordRuleMode.Warn);

    [Theory]
    [InlineData("Short-Pass-77", PasswordProblemCodes.TooShort)]
    [InlineData("L@ngl3y-Garden-Party", PasswordProblemCodes.AccountName)]
    [InlineData("Quiet-Rivers-1234-x", PasswordProblemCodes.CharacterRun)]
    [InlineData("Quiet-Rivers-Summer2025", PasswordProblemCodes.SeasonAndYear)]
    [InlineData("P@ssw0rd!P@ssw0rd!", PasswordProblemCodes.TooWeak)]
    public void SHIPs_own_rules_are_checked_live_with_their_codes(string password, string failing)
    {
        var results = PasswordRules.Evaluate(Policy with { Quality = Quality }, password, "jordan.langley", "Jordan Langley");

        Assert.Equal([failing], results.Where(result => !result.IsMet).Select(result => result.Code));
        Assert.True(PasswordRules.AllMet(PasswordRules.Evaluate(Policy with { Quality = Quality }, "Quiet-Rivers-Glow-7x", "jordan.langley", "Jordan Langley")));
    }

    [Fact]
    public void A_longer_minimum_replaces_the_domains_and_when_it_only_warns_the_domains_still_blocks()
    {
        var enforced = PasswordRules.Evaluate(Policy with { Quality = Quality }, "Quiet-Rivers", "jordan.langley", "Jordan Langley");
        var warned = PasswordRules.Evaluate(Policy with { Quality = Quality }, "Quiet-Rivers", "jordan.langley", "Jordan Langley", qualityWarnsOnly: true);
        var tooShort = PasswordRules.Evaluate(Policy with { Quality = Quality }, "Quiet-Riv", "jordan.langley", "Jordan Langley", qualityWarnsOnly: true);

        Assert.Equal(["At least 14 characters"], enforced.Where(result => result.Description.StartsWith("At least 1", StringComparison.Ordinal)).Select(result => result.Description));
        Assert.Equal(["At least 14 characters (10 required)"], warned.Where(result => result.Description.StartsWith("At least 1", StringComparison.Ordinal)).Select(result => result.Description));
        Assert.False(PasswordRules.AllMet(enforced));
        Assert.True(PasswordRules.AllMet(warned));
        Assert.False(PasswordRules.AllMet(tooShort));
    }

    [Theory]
    [InlineData("Quiet-Rivers-Glow-7x", true)]
    [InlineData("L@ngl3y-Garden-Party", true)]
    [InlineData("Langley-Garden-Party", false)]
    public void When_SHIPs_names_rule_only_warns_one_names_rule_still_blocks_what_the_domain_refuses(string password, bool canSubmit)
    {
        var warned = PasswordRules.Evaluate(Policy with { Quality = Quality }, password, "jordan.langley", "Jordan Langley", qualityWarnsOnly: true);

        Assert.Single(warned, result => result.Description.Contains("name", StringComparison.Ordinal));
        Assert.Equal(canSubmit, PasswordRules.AllMet(warned));
    }

    [Fact]
    public void Generated_passwords_meet_SHIPs_rules_too()
    {
        var policy = Policy with { Quality = Quality with { MinimumLength = 24, MaxCharacterRun = 2 } };

        var passwords = Enumerable.Range(0, 20).Select(_ => PasswordGenerator.Generate(policy, "ann", "Ann Example")).ToList();

        Assert.All(passwords, password => Assert.True(PasswordRules.AllMet(PasswordRules.Evaluate(policy, password, "ann", "Ann Example")), password));
    }
}
