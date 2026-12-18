using System.Net;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class AdminPortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "josh.lovelace", FakeDirectory.Password)).Dispose();
        return browser;
    }

    [Fact]
    public async Task The_console_needs_a_signed_in_user()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();

        using var response = await browser.GetAsync(new Uri("/admin/users", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("http://localhost/signin?returnUrl=%2Fadmin%2Fusers", response.Headers.Location?.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Other Admins", "Directory admins only")]
    [InlineData(null, "The directory admin console is turned off")]
    public async Task Non_admins_are_refused_and_see_no_directory_data(string? group, string message)
    {
        // No group means the key is left out of policy.json entirely; a null value would be refused as malformed.
        var policy = group is null ? new Dictionary<string, string?>() : new Dictionary<string, string?> { ["Admin:Group"] = group };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var response = await browser.GetAsync(new Uri("/admin/users?q=ann", UriKind.Relative), ct);
        var page = await response.Content.ReadAsStringAsync(ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains(message, page, StringComparison.Ordinal);
        Assert.DoesNotContain("Ann Example", page, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.AdminCalls);
        Assert.DoesNotContain("aria-label=\"Directory admin\"", home, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Admins_get_the_console_link_the_user_list_and_user_details()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        var ann = FakeDirectory.Ann.Summary.Id.ToString("D");

        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);
        var users = await browser.GetStringAsync(new Uri("/admin/users", UriKind.Relative), ct);
        var search = await browser.GetStringAsync(new Uri("/admin/users?q=bob", UriKind.Relative), ct);
        var details = await browser.GetStringAsync(new Uri($"/admin/users/{ann}", UriKind.Relative), ct);

        Assert.Contains("aria-label=\"Directory admin\"", home, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/users/{ann}\"", users, StringComparison.Ordinal);
        Assert.Contains("Bob Locked", search, StringComparison.Ordinal);
        Assert.DoesNotContain("Ann Example", search, StringComparison.Ordinal);
        Assert.Contains("ann.example@example.test", details, StringComparison.Ordinal);
        Assert.Contains("Reset password", details, StringComparison.Ordinal);
        Assert.All(portal.Directory.AdminCalls, call => Assert.EndsWith("by josh.lovelace", call, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Sign_in_explains_why_an_admin_is_asked_to_sign_in_again()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        var returnUrl = $"/admin/users/{FakeDirectory.Ann.Summary.Id:D}";

        var page = await browser.GetStringAsync(
            new Uri($"/signin?error=admin_reauth_required&returnUrl={Uri.EscapeDataString(returnUrl)}", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Contains("sign in again to continue", page, StringComparison.Ordinal);
        Assert.Contains($"value=\"{returnUrl}\"", page, StringComparison.Ordinal);
    }
}
