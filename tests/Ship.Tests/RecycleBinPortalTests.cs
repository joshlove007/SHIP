using System.Net;
using Ship.Channel;
using Ship.Portal.Components.Admin;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class RecycleBinPortalTests
{
    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    private static async Task<string> PageAsync(HttpClient browser, string path) =>
        WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken));

    [Fact]
    public async Task The_deleted_page_lists_what_can_be_restored_and_where_it_was()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup });
        var oldProjects = portal.Directory.AddOu("OU=Old projects," + FakeDirectory.DomainDn);
        portal.Directory.AddObjectUser("CN=Old Account,OU=Old projects," + FakeDirectory.DomainDn, "old.account");
        portal.Directory.MarkDeleted(oldProjects, DateTimeOffset.UtcNow.AddDays(-1));
        portal.Directory.MarkDeleted(FakeDirectory.Ann.Summary.Id, DateTimeOffset.UtcNow.AddDays(-2));
        using var browser = await SignInAsync(portal);

        var page = await PageAsync(browser, "/admin/deleted");
        var users = await PageAsync(browser, "/admin/deleted?type=User&q=ann");

        Assert.Contains("restored for 180 days after they're deleted", page, StringComparison.Ordinal);
        Assert.Contains("Old Account", page, StringComparison.Ordinal);
        Assert.Contains("Deleted too", page, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.StaffOuId:D}\"", page, StringComparison.Ordinal);
        Assert.Contains("Restore Ann Example", page, StringComparison.Ordinal);
        Assert.Contains("Ann Example", users, StringComparison.Ordinal);
        Assert.DoesNotContain("Old Account", users, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.LifecycleCalls);
    }

    [Fact]
    public void The_restore_dialog_says_it_is_back_only_when_the_object_itself_came_back()
    {
        var target = new AdminDeletedObject(Guid.NewGuid(), AdminObjectKind.User, "Old Account", "old.account", null, null, null, true, false, false);
        var ou = new AdminLifecycleOutcome(Guid.NewGuid(), "Old projects", true);

        var partly = RestoreDialog.Heading(target, new AdminRestoreResult([ou, new AdminLifecycleOutcome(target.Id, target.Name, false, AdminErrorCodes.AccessDenied, "No.")], null));
        var whole = RestoreDialog.Heading(target, new AdminRestoreResult([ou, new AdminLifecycleOutcome(target.Id, target.Name, true)], null));

        Assert.Equal("Old Account wasn't restored", partly);
        Assert.Equal("Old Account is back", whole);
        Assert.Equal("Restore Old Account", RestoreDialog.Heading(target, null));
    }

    [Fact]
    public async Task With_restoring_turned_off_the_list_is_read_only()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?>
        {
            ["Admin:Group"] = FakeDirectory.AdminGroup,
            ["RecycleBin:AllowRestore"] = "false",
        });
        portal.Directory.MarkDeleted(FakeDirectory.Ann.Summary.Id, DateTimeOffset.UtcNow.AddDays(-2));
        using var browser = await SignInAsync(portal);

        var page = await PageAsync(browser, "/admin/deleted");

        Assert.Contains("Ann Example", page, StringComparison.Ordinal);
        Assert.Contains("this list is read-only", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Restore Ann Example", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_the_recycle_bin_the_page_explains_it_and_how_to_turn_it_on()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup });
        portal.Directory.RecycleBinEnabled = false;
        using var browser = await SignInAsync(portal);

        var page = await PageAsync(browser, "/admin/deleted");

        Assert.Contains("The AD Recycle Bin is off", page, StringComparison.Ordinal);
        Assert.Contains("Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target 'example.test'", page, StringComparison.Ordinal);
        Assert.Contains("SHIP never turns it on itself", page, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.DeletedSearches);
    }

    [Fact]
    public async Task Where_the_object_pages_are_not_offered_the_deleted_page_is_not_either()
    {
        // As in direct LDAP mode, which can't act as the admin.
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup });
        portal.Directory.ObjectsAvailable = false;
        using var browser = await SignInAsync(portal);

        var page = await PageAsync(browser, "/admin/deleted");

        Assert.Contains("need the SHIP broker on a domain controller", page, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/admin/deleted\"", page, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.DeletedSearches);
    }
}
