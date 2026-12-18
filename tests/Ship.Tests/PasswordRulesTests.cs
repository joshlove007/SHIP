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
    [InlineData("Josh.Lovelace-2026!", "josh.lovelace", "Josh M. Lovelace", false)]
    [InlineData("Lovelace#Rules99", "jl", "Josh M. Lovelace", false)]
    [InlineData("M-is-for-Mango-77", "jl", "Josh M. Lovelace", true)]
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
    public void The_name_rule_is_left_to_the_domain_controller_when_the_account_is_not_known()
    {
        var results = PasswordRules.Evaluate(Policy, "Josh.Lovelace-2026!", null, null);

        Assert.DoesNotContain(results, result => result.Description.Contains("name", StringComparison.Ordinal));
    }
}