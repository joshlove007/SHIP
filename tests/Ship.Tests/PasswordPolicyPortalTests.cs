using System.Net;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class PasswordPolicyPortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "josh.lovelace", FakeDirectory.Password)).Dispose();
        return browser;
    }

    private static async Task<string> GetAsync(HttpClient browser, string path) =>
        WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken));

    [Fact]
    public async Task Admins_get_the_password_policies_page_and_a_policys_page_with_who_it_applies_to()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);

        var list = await GetAsync(browser, "/admin/password-policies");
        var admins = await GetAsync(browser, $"/admin/password-policies/{FakeDirectory.AdminsPasswordPolicyId:D}");
        var users = await GetAsync(browser, "/admin/users");

        Assert.Contains("Domain password policy", list, StringComparison.Ordinal);
        Assert.Contains("7 characters", list, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/password-policies/{FakeDirectory.AdminsPasswordPolicyId:D}\"", list, StringComparison.Ordinal);
        Assert.Contains("New policy", list, StringComparison.Ordinal);
        Assert.Contains("16 characters", admins, StringComparison.Ordinal);
        Assert.Contains("Until an admin unlocks it", admins, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.DomainAdminsGroupId:D}\"", admins, StringComparison.Ordinal);
        Assert.Contains("Add users or groups", admins, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/password-policies\"", users, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_users_page_links_the_policy_that_applies_to_them()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);

        var dana = await GetAsync(browser, $"/admin/users/{FakeDirectory.ProtectedDana.Summary.Id:D}");
        var ann = await GetAsync(browser, $"/admin/users/{FakeDirectory.Ann.Summary.Id:D}");

        Assert.Contains($"<a href=\"/admin/password-policies/{FakeDirectory.AdminsPasswordPolicyId:D}\">Admins</a>", dana, StringComparison.Ordinal);
        Assert.Contains("Default domain policy", ann, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Changing_your_password_shows_the_rules_of_your_own_policy()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.Object(FakeDirectory.JoshAsTarget.Summary.Id).Values[PasswordSettingsText.Resultant] = ["CN=Admins," + FakeDirectory.PasswordSettingsContainerDn];
        using var anonymous = portal.CreateBrowser();
        using var browser = await SignInAsync(portal);

        var signedOut = await GetAsync(anonymous, "/password");
        var signedIn = await GetAsync(browser, "/password");

        Assert.Contains("At least 10 characters", signedOut, StringComparison.Ordinal);
        Assert.Contains("At least 16 characters", signedIn, StringComparison.Ordinal);
        Assert.Contains("Your account has its own password rules", signedIn, StringComparison.Ordinal);
        Assert.DoesNotContain("Admins", signedIn, StringComparison.Ordinal);
    }
}
