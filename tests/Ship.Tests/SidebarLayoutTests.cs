using Ship.Portal.Components.Sidebar;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>The sidebar layout: each person's own choice, the top bar unless they pick it, and never inside a frame.</summary>
public class SidebarLayoutTests
{
    private const string Menu = "id=\"ow-sidebar\"";
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    [Theory]
    [InlineData("sidebar", "top", "sidebar")]
    [InlineData("top", "sidebar", "top")]
    [InlineData(null, "sidebar", "sidebar")]
    [InlineData(null, "<script>", "top")]
    [InlineData(null, null, "top")]
    public void The_profile_wins_over_the_cookie_and_both_over_the_default(string? profile, string? cookie, string expected) =>
        Assert.Equal(expected, OwLayoutChoice.From(profile, cookie, OwLayoutChoice.TopBar));

    [Fact]
    public async Task A_person_picks_the_sidebar_and_it_follows_them_to_another_browser()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;

        var before = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(before),
            ["layout"] = "sidebar",
            ["returnUrl"] = "/me",
        });
        using var saved = await browser.PostAsync(new Uri("/layout", UriKind.Relative), content, ct);
        var console = await browser.GetStringAsync(new Uri("/admin/users", UriKind.Relative), ct);

        using var other = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(other, "jordan.langley", FakeDirectory.Password)).Dispose();
        var elsewhere = await other.GetStringAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.DoesNotContain(Menu, before, StringComparison.Ordinal);
        Assert.Contains(Menu, console, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/activity\"", console, StringComparison.Ordinal);
        Assert.DoesNotContain("class=\"ship-admin-nav\"", console, StringComparison.Ordinal);
        Assert.Contains(Menu, elsewhere, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_choice_needs_a_signed_in_person_and_the_pages_token()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var anonymous = new FormUrlEncodedContent(new Dictionary<string, string> { ["layout"] = "sidebar" });
        using var refused = await browser.PostAsync(new Uri("/layout", UriKind.Relative), anonymous, ct);
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        using var forged = new FormUrlEncodedContent(new Dictionary<string, string> { ["layout"] = "sidebar" });
        using var rejected = await browser.PostAsync(new Uri("/layout", UriKind.Relative), forged, ct);
        var page = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.DoesNotContain("ship-layout=", string.Join(";", refused.Headers.TryGetValues("Set-Cookie", out var set) ? set : []), StringComparison.Ordinal);
        Assert.False(rejected.IsSuccessStatusCode);
        Assert.DoesNotContain(Menu, page, StringComparison.Ordinal);
    }
}
