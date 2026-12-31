using System.Net;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class AdminLifecyclePortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    [Fact]
    public async Task The_copy_page_starts_from_the_users_groups_and_details_but_none_of_their_names_or_contact_details()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var ann = portal.Directory.Object(FakeDirectory.Ann.Summary.Id);
        ann.Values["title"] = ["Engineer"];
        ann.Values["profilePath"] = [@"\\files\profiles\ann.example"];
        ann.Values["otherMailbox"] = ["ann@personal.example"];
        ann.Values["mobile"] = ["+1 555 0101"];
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var user = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}", UriKind.Relative), ct));
        var copy = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}/copy", UriKind.Relative), ct));

        Assert.Contains("More actions for Ann Example", user, StringComparison.Ordinal);
        Assert.Contains("Copied from Ann Example", copy, StringComparison.Ordinal);
        Assert.Contains("Engineer", copy, StringComparison.Ordinal);
        Assert.Contains(@"\\files\profiles\%username%", copy, StringComparison.Ordinal);
        Assert.Contains("example.test/Staff", copy, StringComparison.Ordinal);
        Assert.Contains(">Staff<", copy, StringComparison.Ordinal);
        Assert.DoesNotContain("ann@personal.example", copy, StringComparison.Ordinal);
        Assert.DoesNotContain("+1 555 0101", copy, StringComparison.Ordinal);
        Assert.DoesNotContain("ann.example@example.test", copy, StringComparison.Ordinal);
        Assert.All(portal.Directory.AdminCalls, call => Assert.EndsWith("by jordan.langley", call, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Critical_objects_get_no_lifecycle_actions()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var dc = await browser.GetStringAsync(new Uri($"/admin/objects/{FakeDirectory.DomainControllerId:D}", UriKind.Relative), ct);
        var group = await browser.GetStringAsync(new Uri($"/admin/objects/{FakeDirectory.StaffGroupId:D}", UriKind.Relative), ct);

        Assert.DoesNotContain("More actions for", dc, StringComparison.Ordinal);
        Assert.Contains("More actions for Staff", group, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Where_the_object_pages_are_not_offered_users_cannot_be_copied_renamed_moved_or_deleted()
    {
        // As in direct LDAP mode, which can't act as the admin.
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.ObjectsAvailable = false;
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var user = await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}", UriKind.Relative), ct);
        var copy = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}/copy", UriKind.Relative), ct));

        Assert.DoesNotContain("More actions for", user, StringComparison.Ordinal);
        Assert.Contains("need the SHIP broker on a domain controller", copy, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.LifecycleCalls);
        Assert.Empty(portal.Directory.RequestedAttributes);
    }
}
