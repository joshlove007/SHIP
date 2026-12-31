using System.ComponentModel.DataAnnotations;
using System.Reflection;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Portal.Components.Settings;

namespace Ship.Tests;

/// <summary>Which help goes behind "Learn more": background only, never a warning. Checked against the real settings.</summary>
public class HelpTextTests
{
    private static readonly string[] RiskWords =
        ["warning", "risk", "own rights", "without warning", "Only for a portal", "Off:", "takeover", "take over", "can sign in as", "password resets for others", "can't be undone", "cannot be undone", "permanently", "secret can", "everyone's", "delete accounts"];

    private static readonly List<string> Descriptions = typeof(AdminPolicy).Assembly.GetTypes()
        .SelectMany(type => type.GetProperties().Cast<MemberInfo>().Append(type))
        .Select(member => member.GetCustomAttribute<DisplayAttribute>()?.Description ?? member.GetCustomAttribute<SettingsSectionAttribute>()?.Description)
        .OfType<string>()
        .ToList();

    [Fact]
    public void Every_listed_text_is_a_real_setting_and_hides_no_warning()
    {
        foreach (var text in HelpText.Foldable)
        {
            // Whole and unchanged: a listed text that no longer matches its setting would silently stop folding.
            Assert.Contains(text, Descriptions);
            var (_, more) = HelpText.Split(text);

            Assert.NotNull(more);
            Assert.All(RiskWords, word => Assert.DoesNotContain(word, more, StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void A_text_with_anything_added_shows_whole() =>
        Assert.All(HelpText.Foldable, text =>
        {
            var longer = $"{text} This cannot be undone.";
            Assert.Equal((longer, null), HelpText.Split(longer));
        });

    [Theory]
    [InlineData("Keep the on-premises SID")]
    [InlineData("On: password resets, creating users")]
    [InlineData("Sign-in, password changes and the other pages that take a password")]
    [InlineData("Report only writes a report")]
    [InlineData("Enforced only in SHIP:")]
    public void Warnings_are_always_shown_whole(string start)
    {
        var text = Assert.Single(Descriptions.Where(description => description.StartsWith(start, StringComparison.Ordinal)).Distinct());

        Assert.Equal((text, null), HelpText.Split(text));
    }
}
