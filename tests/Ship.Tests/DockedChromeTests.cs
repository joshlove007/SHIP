using Ship.Portal.Components.Layout;
using Ship.Portal.Components.Pages;

namespace Ship.Tests;

/// <summary>SHIP docked in a home portal doesn't repeat what the portal's own bar already has (SH-17, SH-22, SH-24).</summary>
public class DockedChromeTests
{
    private static readonly string Css = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Ship.Portal", "wwwroot", "app.css"));

    private static readonly string Footer = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Ship.Portal", "Components", "Layout", "FramedFooter.razor"));

    [Theory]
    [InlineData(true, false, false, true, "/admin")]
    [InlineData(true, true, false, false, "/me")]
    [InlineData(false, true, false, true, "/helpdesk")]
    [InlineData(false, false, true, true, "/family")]
    [InlineData(true, false, true, false, "/family")]
    [InlineData(false, false, false, true, "/me")]
    public void Home_in_a_frame_goes_on_to_the_most_useful_page(bool admin, bool helpdesk, bool parent, bool consoleInFrames, string expected) =>
        Assert.Equal(expected, Home.FramedStart(new Home.HomeView("Ann", admin, IsHelpdesk: helpdesk, IsParent: parent), consoleInFrames));

    [Fact]
    public void Home_sends_admins_to_the_console_only_when_this_frames_host_may_show_it()
    {
        const string a = "https://a.example.com", b = "https://b.example.com";

        // Portal A is paired without the console and B with it: which one frames this Home isn't known yet, so it's no.
        Assert.False(Home.ConsoleHere(new EmbedStart(true), null, [a, b], [b]));
        Assert.Equal("/me", Home.FramedStart(new Home.HomeView("Ann", true, IsHelpdesk: true), Home.ConsoleHere(new EmbedStart(true), null, [a, b], [b])));
        // Known for this request (the frame said it's in B), or every framing origin allows it.
        Assert.True(Home.ConsoleHere(new EmbedStart(true, ConsoleAllowed: true), null, [a, b], [b]));
        Assert.True(Home.ConsoleHere(new EmbedStart(true), null, [a, b], [b, "HTTPS://A.EXAMPLE.COM"]));
        Assert.False(Home.ConsoleHere(new EmbedStart(true), null, [], []));

        // Once this live page knows its host (B's welcome after a first load at /me), B's own grant decides, either way.
        Assert.True(Home.ConsoleHere(new EmbedStart(true), b, [a, b], [b]));
        Assert.False(Home.ConsoleHere(new EmbedStart(true, ConsoleAllowed: true), a, [a, b], [b]));
        Assert.Equal("/admin", Home.FramedStart(new Home.HomeView("Ann", true), Home.ConsoleHere(new EmbedStart(true), b, [a, b], [b])));
    }

    [Fact]
    public void Framed_sections_have_no_home_that_would_only_go_somewhere_else()
    {
        var sections = FramedSections.Build(true, true, true, true, true, settingsHere: true);

        Assert.DoesNotContain(sections, section => section.Id == "home" || section.Path == "/");
        Assert.Equal("me", sections[0].Id);
        Assert.DoesNotContain(sections, section => section.Id == "family");
    }

    [Fact]
    public void A_parent_keeps_a_way_back_to_my_family()
    {
        var sections = FramedSections.Build(true, false, false, false, false, isParent: true);

        Assert.Equal(["me", "family"], sections.Select(section => section.Id));
        Assert.Equal("/family", sections[1].Path);
        Assert.False(sections[1].Console);
    }

    [Fact]
    public void The_hidden_section_row_keeps_its_side_padding_so_the_account_button_never_sticks_out()
    {
        // The account button reaches 6px into the row's padding (margin-right: -6px); zeroing the padding while the row is
        // hidden made it stick out of every docked page and gave it a sideways scroll bar.
        var hidden = Css[Css.IndexOf("html[data-ship-dock-pending] .ship-framed-bar {", StringComparison.Ordinal)..];
        hidden = hidden[..hidden.IndexOf('}', StringComparison.Ordinal)];

        Assert.Contains("padding-top: 0;", hidden, StringComparison.Ordinal);
        Assert.Contains("padding-bottom: 0;", hidden, StringComparison.Ordinal);
        Assert.DoesNotContain("padding: 0;", hidden, StringComparison.Ordinal);
    }

    [Fact]
    public void The_framed_footer_leaves_what_the_host_already_shows_to_the_host()
    {
        Assert.DoesNotContain(">Open in a new tab</a>", Footer, StringComparison.Ordinal);
        Assert.Contains("class=\"ship-framed-foot-name\" data-ship-docked-hide", Footer, StringComparison.Ordinal);
        Assert.Contains("html[data-ship-same-person] .ship-framed-foot-name", Css, StringComparison.Ordinal);
        Assert.Contains("html[data-ship-docked][data-ship-host-theme] .ship-framed-foot", Css, StringComparison.Ordinal);
    }

    private static string RepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("Ship.slnx wasn't found above the test folder.");
    }
}
