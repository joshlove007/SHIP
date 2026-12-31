using System.Net;
using Ship.Broker.Core.AdminDelegation;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class AdminDelegationPortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    [Fact]
    public async Task The_permissions_tab_shows_decoded_entries_risky_ones_and_delegate_control_on_OUs()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var staff = FakeDirectory.DomainSid + "-3110";
        portal.Directory.SetPermissions(FakeDirectory.GroupsOuId, FakeDirectory.DomainSid + "-512",
            AccessEntry.Allow(FakeDirectory.DomainSid + "-512", AccessRights.FullControl, 0),
            AccessEntry.Allow(staff, AccessRights.WriteDac, 0),
            AccessEntry.Allow(staff, AccessRights.ControlAccess, AccessEntry.ContainerInherit | AccessEntry.InheritOnly, FakeDirectory.ResetPasswordRight, FakeDirectory.UserClass),
            AccessEntry.Allow(staff, AccessRights.ReadProperty | AccessRights.WriteProperty, AccessEntry.ContainerInherit | AccessEntry.InheritOnly, FakeDirectory.PwdLastSetAttribute, FakeDirectory.UserClass));
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);

        var ou = WebUtility.HtmlDecode(await GetAsync($"/admin/objects/{FakeDirectory.GroupsOuId:D}?tab=permissions"));
        var ouContents = WebUtility.HtmlDecode(await GetAsync($"/admin/objects/{FakeDirectory.GroupsOuId:D}"));
        var criticalOu = WebUtility.HtmlDecode(await GetAsync($"/admin/objects/{FakeDirectory.DomainControllersOuId:D}"));
        var user = WebUtility.HtmlDecode(await GetAsync($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}?tab=permissions"));
        var wizard = WebUtility.HtmlDecode(await GetAsync($"/admin/objects/{FakeDirectory.GroupsOuId:D}/delegate"));
        var domain = WebUtility.HtmlDecode(await GetAsync($"/admin/objects/{FakeDirectory.DomainControllersOuId:D}/delegate"));

        Assert.Contains("Domain Admins", ou, StringComparison.Ordinal);
        Assert.Contains("Modify permissions", ou, StringComparison.Ordinal);
        Assert.Contains("Can change the permissions", ou, StringComparison.Ordinal);
        Assert.Contains("Reset Password", ou, StringComparison.Ordinal);
        Assert.Contains("Descendant user objects", ou, StringComparison.Ordinal);
        Assert.Contains("Delegated here", ou, StringComparison.Ordinal);
        Assert.Contains("Take back", ou, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.GroupsOuId:D}/delegate\"", ou, StringComparison.Ordinal);
        // The OU's own command bar offers it on every tab, not only under Permissions.
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.GroupsOuId:D}/delegate\"", ouContents, StringComparison.Ordinal);
        Assert.DoesNotContain("/delegate\"", criticalOu, StringComparison.Ordinal);
        Assert.Contains("Check effective access", user, StringComparison.Ordinal);
        Assert.DoesNotContain("Delegate control</", user, StringComparison.Ordinal);
        Assert.Contains("Reset user passwords and force password change at next sign-in", wizard, StringComparison.Ordinal);
        Assert.Contains("Read LAPS passwords", wizard, StringComparison.Ordinal);
        Assert.Contains("Custom permissions", wizard, StringComparison.Ordinal);
        Assert.Contains("critical to the domain", domain, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.PermissionWrites);
        Assert.All(portal.Directory.AdminCalls, call => Assert.EndsWith("by jordan.langley", call, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Where_the_object_pages_are_not_offered_there_is_no_permissions_tab()
    {
        // As in direct LDAP mode, which can't act as the admin.
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.ObjectsAvailable = false;
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var user = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}?tab=permissions", UriKind.Relative), ct));
        var wizard = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/objects/{FakeDirectory.GroupsOuId:D}/delegate", UriKind.Relative), ct));

        Assert.DoesNotContain(">Permissions<", user, StringComparison.Ordinal);
        Assert.Contains("need the SHIP broker on a domain controller", wizard, StringComparison.Ordinal);
        Assert.DoesNotContain(portal.Directory.AdminCalls, call => call.StartsWith("read permissions", StringComparison.Ordinal));
    }
}
