using Ship.Portal.Components.Settings;

namespace Ship.Tests;

/// <summary>Where a setting's long help is cut for "Learn more".</summary>
public class HelpTextTests
{
    private static readonly string Long = string.Join(' ', Enumerable.Repeat("It also does something else.", 10));

    [Fact]
    public void A_short_text_is_shown_whole() => Assert.Equal(("One. Two.", null), HelpText.Split("One. Two."));

    [Fact]
    public void A_long_text_is_cut_after_its_first_sentence() =>
        Assert.Equal(("Ask again, e.g. After a day.", Long), HelpText.Split("Ask again, e.g. After a day. " + Long));

    [Fact]
    public void A_long_single_sentence_stays_whole()
    {
        var one = new string('a', HelpText.ShownWhole + 1);

        Assert.Equal((one, null), HelpText.Split(one));
    }
}
