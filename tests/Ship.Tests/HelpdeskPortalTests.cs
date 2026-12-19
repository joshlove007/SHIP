using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class HelpdeskPortalTests
{
    private static readonly Dictionary<string, string?> Policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Helpdesk:Enabled"] = "true",
        ["Helpdesk:Groups:0"] = FakeDirectory.HelpdeskGroup,
        ["Helpdesk:ScopeOus:0"] = "OU=Staff,DC=example,DC=test",
        ["Helpdesk:ProfileFields:0"] = "title",
    };

    private static async Task<PortalWithBroker> StartAsync(IDictionary<string, string?>? policy = null)
    {
        var portal = await PortalWithBroker.StartAsync(policy: policy ?? Policy, brokerServices: services => services.AddSingleton<IBrokerMailer>(new FakeMailer()));
        var kim = portal.Directory.Add("1500", "kim.helpdesk", "kim@personal.example", groups: [FakeDirectory.DomainUsers, FakeDirectory.Helpdesk], container: "OU=IT,DC=example,DC=test");
        portal.Directory.GroupMembers[FakeDirectory.HelpdeskGroup] = [kim.Sid];
        portal.Directory.AddHelpdeskTarget(FakeDirectory.Ann, "ann@personal.example");
        portal.Directory.AddHelpdeskTarget(FakeDirectory.JoshAsTarget, FakeDirectory.JoshRecoveryEmail, groups: [FakeDirectory.DomainUsers, FakeDirectory.AdminGroupSid]);
        return portal;
    }

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal, string username)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, username, FakeDirectory.Password)).Dispose();
        return browser;
    }

    [Fact]
    public async Task People_outside_the_helpdesk_are_refused_and_see_no_directory_data()
    {
        await using var portal = await StartAsync();
        using var browser = await SignInAsync(portal, "josh.lovelace");
        var ct = TestContext.Current.CancellationToken;

        using var response = await browser.GetAsync(new Uri($"/helpdesk/users/{FakeDirectory.Ann.Summary.Id:D}", UriKind.Relative), ct);
        var page = await response.Content.ReadAsStringAsync(ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("Helpdesk only", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Ann Example", page, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/helpdesk\"", home, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.HelpdeskSearches);
    }

    [Fact]
    public async Task Outside_the_allowed_networks_the_helpdesk_says_so()
    {
        // The test server reports no client address, which counts as outside.
        await using var portal = await StartAsync(new Dictionary<string, string?>(Policy) { ["Admin:AllowedNetworks:0"] = "10.0.0.0/8" });
        using var browser = await SignInAsync(portal, "kim.helpdesk");
        var ct = TestContext.Current.CancellationToken;

        using var response = await browser.GetAsync(new Uri("/helpdesk?q=ann", UriKind.Relative), ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("The helpdesk is only available from your network.", await response.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/helpdesk\"", home, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.HelpdeskSearches);
    }
    [Fact]
    public async Task The_helpdesk_finds_people_in_scope_and_shows_their_card_with_ways_to_check_them()
    {
        await using var portal = await StartAsync();
        using var browser = await SignInAsync(portal, "kim.helpdesk");
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);

        var home = await GetAsync("/");
        var search = WebUtility.HtmlDecode(await GetAsync("/helpdesk?q=ann"));
        var ann = WebUtility.HtmlDecode(await GetAsync($"/helpdesk/users/{FakeDirectory.Ann.Summary.Id:D}"));
        var josh = WebUtility.HtmlDecode(await GetAsync($"/helpdesk/users/{FakeDirectory.JoshAsTarget.Summary.Id:D}"));

        Assert.Contains("href=\"/helpdesk\"", home, StringComparison.Ordinal);
        Assert.Contains($"href=\"/helpdesk/users/{FakeDirectory.Ann.Summary.Id:D}\"", search, StringComparison.Ordinal);
        Assert.DoesNotContain("Bob Locked", search, StringComparison.Ordinal);
        Assert.Contains("Engineer", ann, StringComparison.Ordinal);
        Assert.DoesNotContain("Test account", ann, StringComparison.Ordinal);
        Assert.Contains("Check it's them", ann, StringComparison.Ordinal);
        Assert.Contains("Send a code", ann, StringComparison.Ordinal);
        Assert.Contains("Check it's them first with a code by email", ann, StringComparison.Ordinal);
        Assert.DoesNotContain("ann@personal.example", ann, StringComparison.Ordinal);
        Assert.Contains("The helpdesk can't change this account", josh, StringComparison.Ordinal);
        Assert.DoesNotContain("Send a code", josh, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_set_password_page_opens_without_signing_in_and_keeps_the_link_out_of_the_request()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();

        using var response = await browser.GetAsync(new Uri("/set-password", UriKind.Relative), TestContext.Current.CancellationToken);
        var page = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Opening your link", page, StringComparison.Ordinal);
    }
}
