using System.Net;
using Ship.Broker.Core.History;
using Ship.Channel;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class HistoryPortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    [Fact]
    public async Task A_plain_GET_of_the_activity_page_searches_nothing_and_logs_nothing()
    {
        var log = new FakeAuditLog(TimeProvider.System);
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var page = await browser.GetStringAsync(new Uri("/admin/activity?feature=signin&actor=jordan", UriKind.Relative), ct);
        var nothing = await browser.GetStringAsync(new Uri("/admin/activity?outcome=failed", UriKind.Relative), ct);
        var invalid = await browser.GetStringAsync(new Uri("/admin/activity?feature=nope", UriKind.Relative), ct);
        var farAway = await browser.GetStringAsync(new Uri("/admin/activity?to=9999-12-31", UriKind.Relative), ct);

        Assert.Contains("href=\"/admin/activity\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Sign-in succeeded for jordan.langley.", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Sign-in succeeded", nothing, StringComparison.Ordinal);
        Assert.Contains("This address has filters SHIP", invalid, StringComparison.Ordinal);
        Assert.Contains("This address has filters SHIP", farAway, StringComparison.Ordinal);
        // The search (and the audit event it writes) waits for the interactive page, so no GET reads the log.
        Assert.Empty(log.Queries);
    }

    [Fact]
    public async Task Activity_downloads_are_csv_that_spreadsheets_cannot_run()
    {
        var log = new FakeAuditLog(TimeProvider.System);
        log.Add(4002, AuditLogLevel.Warning, "Category: Ship.Broker.Core.Registration.RegistrationCreateOperation\nEventId: 4002\nActor: =cmd|' /C calc'!A0\n\n=HYPERLINK(\"http://evil\") refused.",
            DateTimeOffset.UtcNow.AddMinutes(-1));
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var response = await PortalWithBroker.PostDownloadAsync(browser, "/admin/activity/export?outcome=refused");
        var csv = await response.Content.ReadAsStringAsync(ct);
        using var invalid = await PortalWithBroker.PostDownloadAsync(browser, "/admin/activity/export?filter=(objectClass=*)");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/csv", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString(), StringComparison.Ordinal);
        Assert.StartsWith("\"Time (UTC)\",\"Event ID\"", csv.TrimStart('\uFEFF'), StringComparison.Ordinal);
        Assert.Contains("\"4002\",\"Self-registration\",\"Refused or warned\",\"'=cmd|' /C calc'!A0\"", csv, StringComparison.Ordinal);
        Assert.Contains("\"'=HYPERLINK(\"\"http://evil\"\") refused.\"", csv, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Single(log.Records, record => record.EventId == 7501);
    }

    [Fact]
    public async Task Opening_a_download_address_or_posting_without_antiforgery_downloads_and_records_nothing()
    {
        // Another page can make a signed-in admin's browser GET any address (an image, a frame) or post a form to it.
        var log = new FakeAuditLog(TimeProvider.System);
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var opened = await browser.GetAsync(new Uri("/admin/activity/export?outcome=refused", UriKind.Relative), ct);
        using var forged = await PortalWithBroker.PostDownloadAsync(browser, "/admin/activity/export?outcome=refused", token: string.Empty);
        using var posted = await PortalWithBroker.PostDownloadAsync(browser, "/admin/activity/export?outcome=refused");

        Assert.NotEqual("text/csv", opened.Content.Headers.ContentType?.MediaType);
        Assert.False(opened.IsSuccessStatusCode && opened.Content.Headers.ContentDisposition is not null);
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal(HttpStatusCode.OK, posted.StatusCode);
        Assert.Single(log.Records, record => record.EventId == 7501);
    }

    [Fact]
    public async Task An_objects_history_tab_shows_its_attribute_history_and_ship_activity()
    {
        var log = new FakeAuditLog(TimeProvider.System);
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register);
        var changed = DateTimeOffset.UtcNow.AddDays(-2);
        portal.Directory.Object(FakeDirectory.WorkstationId).Values["msDS-ReplAttributeMetaData"] =
        [
            $"<DS_REPL_ATTR_META_DATA><pszAttributeName>operatingSystem</pszAttributeName><dwVersion>4</dwVersion><ftimeLastOriginatingChange>{changed.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}</ftimeLastOriginatingChange><pszLastOriginatingDsaDN>CN=NTDS Settings,CN=DC07,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=example,DC=test</pszLastOriginatingDsaDN></DS_REPL_ATTR_META_DATA>",
            $"<DS_REPL_ATTR_META_DATA><pszAttributeName>ms-Mcs-AdmPwd</pszAttributeName><dwVersion>9</dwVersion><ftimeLastOriginatingChange>{changed.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}</ftimeLastOriginatingChange></DS_REPL_ATTR_META_DATA>",
        ];
        log.Add(7302, AuditLogLevel.Information, $"Category: Ship.Broker.Core.Admin.AdminSecretGate\nEventId: 7302\nActor: dana.admin\nTargets: {FakeDirectory.WorkstationId:D}\n\nAdmin dana.admin expired the LAPS password of WS-ANN$.",
            DateTimeOffset.UtcNow.AddHours(-3));
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var page = await browser.GetStringAsync(new Uri($"/admin/objects/{FakeDirectory.WorkstationId:D}?tab=history", UriKind.Relative), ct);

        Assert.Contains("Attribute history", page, StringComparison.Ordinal);
        Assert.Contains("operatingSystem", page, StringComparison.Ordinal);
        Assert.Contains("DC07", page, StringComparison.Ordinal);
        Assert.Contains("Secret, value never shown", page, StringComparison.Ordinal);
        Assert.Contains("expired the LAPS password of WS-ANN$", page, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/activity?object={FakeDirectory.WorkstationId:D}\"", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_the_broker_acting_as_the_admin_there_is_no_history_tab_and_the_activity_page_says_why()
    {
        // As in direct LDAP mode: no objects as the admin, and no event log.
        var log = new FakeAuditLog(TimeProvider.System) { IsAvailable = false };
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register);
        portal.Directory.ObjectsAvailable = false;
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var user = await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}?tab=history", UriKind.Relative), ct);
        var activity = await browser.GetStringAsync(new Uri("/admin/activity", UriKind.Relative), ct);

        Assert.DoesNotContain("Attribute history", user, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/activity\"", user, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/activity\"", activity, StringComparison.Ordinal);
        Assert.Empty(log.Queries);
    }
}
