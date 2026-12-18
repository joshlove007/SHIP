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
        using var objectPage = await browser.GetAsync(new Uri($"/admin/objects/{FakeDirectory.StaffGroupId:D}", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, objectPage.StatusCode);
        Assert.Contains(message, page, StringComparison.Ordinal);
        Assert.DoesNotContain("Ann Example", page, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.AdminCalls);
        Assert.Empty(portal.Directory.RequestedAttributes);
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
    public async Task Admins_get_group_and_computer_lists_and_object_pages_with_the_directory_tree()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);

        var groups = await GetAsync("/admin/groups?q=all");
        var computers = await GetAsync("/admin/computers");
        var group = await GetAsync($"/admin/objects/{FakeDirectory.StaffGroupId:D}");
        var ou = await GetAsync($"/admin/objects/{FakeDirectory.StaffOuId:D}");
        var workstation = await GetAsync($"/admin/objects/{FakeDirectory.WorkstationId:D}");
        var dc = await GetAsync($"/admin/objects/{FakeDirectory.DomainControllerId:D}");
        var browse = await GetAsync("/admin/browse");

        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.AllStaffListId:D}\"", groups, StringComparison.Ordinal);
        Assert.Contains("Universal distribution group", groups, StringComparison.Ordinal);
        Assert.DoesNotContain("SHIP Admins", groups, StringComparison.Ordinal);
        Assert.Contains("ws-ann.example.test", computers, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Directory tree\"", group, StringComparison.Ordinal);
        Assert.Contains("Global security group", group, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.JoshAsTarget.Summary.Id:D}\"", group, StringComparison.Ordinal);
        Assert.Contains("All attributes", group, StringComparison.Ordinal);
        Assert.Contains("Protected from deletion", ou, StringComparison.Ordinal);
        Assert.Contains("Windows 11 Pro", workstation, StringComparison.Ordinal);
        Assert.Contains("Disable", workstation, StringComparison.Ordinal);
        Assert.Contains("critical to the domain", dc, StringComparison.Ordinal);
        Assert.DoesNotContain(">Disable<", dc, StringComparison.Ordinal);
        Assert.Contains("Everything at the top of the domain", browse, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Where_groups_computers_and_OUs_are_not_offered_the_console_manages_users_only()
    {
        // As in direct LDAP mode, which can't act as the admin.
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.ObjectsAvailable = false;
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);
        var ann = FakeDirectory.Ann.Summary.Id.ToString("D");

        var users = await GetAsync("/admin/users");
        var groupsTab = WebUtility.HtmlDecode(await GetAsync($"/admin/users/{ann}?tab=groups"));
        var attributesTab = await GetAsync($"/admin/users/{ann}?tab=attributes");
        var accountTab = await GetAsync($"/admin/users/{ann}?tab=account");
        var groups = WebUtility.HtmlDecode(await GetAsync("/admin/groups"));

        Assert.Contains($"href=\"/admin/users/{ann}\"", users, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/admin/groups\"", users, StringComparison.Ordinal);
        Assert.DoesNotContain("Browse the directory", users, StringComparison.Ordinal);
        Assert.Contains("the groups are shown only", groupsTab, StringComparison.Ordinal);
        Assert.DoesNotContain("All attributes", attributesTab, StringComparison.Ordinal);
        Assert.DoesNotContain("Account options", accountTab, StringComparison.Ordinal);
        Assert.Contains("ann.example@example.test", attributesTab, StringComparison.Ordinal);
        Assert.Contains("need the SHIP broker on a domain controller", groups, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.ObjectSearches);
        Assert.Empty(portal.Directory.RequestedAttributes);
    }

    [Fact]
    public async Task A_users_page_shows_their_authenticator_app_and_offers_to_reset_it()
    {
        var policy = new Dictionary<string, string?>(AdminPolicy) { ["Authenticator:Enabled"] = "true", ["Authenticator:Storage"] = "DirectoryAttribute" };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        portal.Directory.AuthenticatorValues[FakeDirectory.Ann.Summary.Sid] = "JBSWY3DPEHPK3PXP";
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var ann = await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}", UriKind.Relative), ct);
        var bob = await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.LockedBob.Summary.Id:D}", UriKind.Relative), ct);

        Assert.Contains("Authenticator set", ann, StringComparison.Ordinal);
        Assert.Contains("Reset authenticator app", ann, StringComparison.Ordinal);
        Assert.DoesNotContain("JBSWY3DPEHPK3PXP", ann, StringComparison.Ordinal);
        Assert.Contains("No authenticator", bob, StringComparison.Ordinal);
        Assert.DoesNotContain("Reset authenticator app", bob, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_users_account_and_organization_tabs_show_their_settings_manager_and_direct_reports()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.Object(FakeDirectory.LockedBob.Summary.Id).Values["userWorkstations"] = ["WS-BOB,LAB-01"];
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        var bob = FakeDirectory.LockedBob.Summary.Id;
        var ann = FakeDirectory.Ann.Summary.Id;

        var account = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{bob:D}?tab=account", UriKind.Relative), ct));
        var organization = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{bob:D}?tab=organization", UriKind.Relative), ct));
        var annOrganization = await browser.GetStringAsync(new Uri($"/admin/users/{ann:D}?tab=organization", UriKind.Relative), ct);

        Assert.Contains("User must change password at next logon", account, StringComparison.Ordinal);
        Assert.Contains("Do not require Kerberos preauthentication", account, StringComparison.Ordinal);
        Assert.Contains("Logon hours", account, StringComparison.Ordinal);
        Assert.Contains("WS-BOB, LAB-01", account, StringComparison.Ordinal);
        Assert.Contains("Support Engineer", organization, StringComparison.Ordinal);
        Assert.Contains("Building 2", organization, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{ann:D}\"", organization, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/users/{bob:D}\"", annOrganization, StringComparison.Ordinal);
        Assert.All(portal.Directory.AdminCalls, call => Assert.EndsWith("by josh.lovelace", call, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Users_opened_as_objects_land_on_their_own_page()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ann = FakeDirectory.Ann.Summary.Id;

        using var response = await browser.GetAsync(new Uri($"/admin/objects/{ann:D}?tab=attributes", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal($"http://localhost/admin/users/{ann:D}?tab=attributes", response.Headers.Location?.ToString());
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
