using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Hygiene;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class HygienePortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static AdminObjectSummary Item(string name, string sam) => new(Guid.NewGuid(), AdminObjectKind.User, name, "CN=x,DC=example,DC=test", "example.test/Staff", sam);

    [Theory]
    [InlineData("=SUM(A1)")]
    [InlineData("+cmd|' /C calc'!A0")]
    [InlineData("-2+3")]
    [InlineData("@SUM(A1)")]
    public void Every_report_download_keeps_spreadsheet_formulas_from_running(string evil)
    {
        var actions = new AdminStaleActions(new AdminBulkOptions(true, 500, [], false), true, true, null);
        var stale = HygieneCsv.Stale(new AdminStaleResult(
            [new AdminStaleAccount(Item(evil, evil), [AdminStaleReason.Inactive], DateTimeOffset.UnixEpoch, AdminSignInSource.Approximate, null, null)],
            90, 30, true, 0, 0, false, 0, null, actions));
        var run = HygieneCsv.Run(new AdminCleanupRun(
            new AdminCleanupRunSummary(Guid.NewGuid(), DateTimeOffset.UnixEpoch, AdminCleanupTrigger.Schedule, AdminCleanupMode.ReportOnly, 1, 0, 0, 0, 0, 0, false),
            "rules", [new AdminCleanupEntry(Guid.NewGuid(), evil, AdminObjectKind.User, evil, AdminStaleReason.Inactive, null, AdminCleanupOutcome.Listed, evil)], 0, actions));
        var enrollment = HygieneCsv.Enrollment(new AdminEnrollmentReport("Domain", new AdminEnrollmentRow("All users", 1, 1, 0, 0, 0, 1),
            [new AdminEnrollmentRow(evil, 1, 1, 0, 0, 0, 1)], false, [], 0, 100));

        var quoted = "\"'" + evil.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
        Assert.Contains(quoted, stale, StringComparison.Ordinal);
        Assert.Contains(quoted, run, StringComparison.Ordinal);
        Assert.Contains(quoted, enrollment, StringComparison.Ordinal);
        Assert.DoesNotContain("," + evil, stale + run + enrollment, StringComparison.Ordinal);
        Assert.DoesNotContain("\"" + evil, stale + run + enrollment, StringComparison.Ordinal);
    }

    [Fact]
    public void The_stale_accounts_address_keeps_the_filter_and_refuses_anything_else()
    {
        var filter = new StaleFilter(120, 45, false, Users: true, Computers: false, IncludeDisabled: true);
        var url = HygieneEndpoints.StaleUrl(filter);
        var query = new QueryCollection(Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri("http://x" + url).Query));

        Assert.Equal(filter, HygieneEndpoints.ParseStale(query));
        Assert.Null(HygieneEndpoints.ParseStale(new QueryCollection(new Dictionary<string, StringValues> { ["inactive"] = "3" })));
        Assert.Null(HygieneEndpoints.ParseStale(new QueryCollection(new Dictionary<string, StringValues> { ["users"] = "0", ["computers"] = "0" })));
        Assert.Null(HygieneEndpoints.ParseStale(new QueryCollection(new Dictionary<string, StringValues> { ["filter"] = "(objectClass=*)" })));
        Assert.Equal(new StaleFilter(), HygieneEndpoints.ParseStale(new QueryCollection()));
    }

    [Fact]
    public async Task Admins_see_stale_accounts_and_download_them_and_others_get_nothing()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var gone = portal.Directory.AddStale(1, "=Long Gone", "long.gone", DateTimeOffset.UtcNow.AddDays(-400), DateTimeOffset.UtcNow.AddDays(-200));
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;

        var page = await browser.GetStringAsync(new Uri("/admin/stale", UriKind.Relative), ct);
        using var export = await PortalWithBroker.PostDownloadAsync(browser, "/admin/stale/export?inactive=90");
        var csv = await export.Content.ReadAsStringAsync(ct);
        using var invalid = await PortalWithBroker.PostDownloadAsync(browser, "/admin/stale/export?inactive=1");

        // A plain GET gets the shell only: the search (and its audit event) waits for the interactive page.
        Assert.DoesNotContain("Long Gone", WebUtility.HtmlDecode(page), StringComparison.Ordinal);
        Assert.Contains("<form method=\"post\" action=\"/admin/stale/export\"", page, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, export.StatusCode);
        Assert.Contains("no-store", export.Headers.CacheControl?.ToString(), StringComparison.Ordinal);
        Assert.Contains("\"'=Long Gone\"", csv, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        _ = gone;

        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var outsider = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(outsider, "jordan.langley", FakeDirectory.Password)).Dispose();
        using var refused = await PortalWithBroker.PostDownloadAsync(outsider, "/admin/stale/export");
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.DoesNotContain("Long Gone", await refused.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        browser.Dispose();
        outsider.Dispose();
    }

    [Fact]
    public async Task A_stale_address_fills_in_the_form_it_gave()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?>(AdminPolicy)
        {
            ["Cleanup:NeverSignedInDays"] = "45",
            ["Cleanup:IncludeExpired"] = "false",
        });
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        var page = await browser.GetStringAsync(new Uri("/admin/stale?inactive=120", UriKind.Relative), TestContext.Current.CancellationToken);

        // The address gave the inactive days. The rest comes from the settings once the list is loaded, which a plain GET
        // doesn't do.
        var values = System.Text.RegularExpressions.Regex.Matches(page, "<input[^>]*type=\"number\"[^>]*>|<input[^>]*inputmode=\"numeric\"[^>]*>")
            .Select(match => System.Text.RegularExpressions.Regex.Match(match.Value, "value=\"([^\"]*)\"").Groups[1].Value)
            .ToList();
        Assert.Equal("120", values[0]);
    }

    [Fact]
    public async Task The_reports_page_shows_enrollment_and_its_downloads_are_csv()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.Object(FakeDirectory.Ann.Summary.Id).Values["otherMailbox"] = ["ann@personal.example"];
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;

        var page = await browser.GetStringAsync(new Uri("/admin/reports", UriKind.Relative), ct);
        using var download = await PortalWithBroker.PostDownloadAsync(browser, "/admin/reports/enrollment/export");
        var enrollment = await download.Content.ReadAsStringAsync(ct);
        using var badScope = await PortalWithBroker.PostDownloadAsync(browser, "/admin/reports/enrollment/export?scope=nope");

        Assert.DoesNotContain("Recovery email", page, StringComparison.Ordinal);
        Assert.StartsWith("\"OU\",\"Users\",\"Recovery email\"", enrollment.TrimStart('\uFEFF'), StringComparison.Ordinal);
        Assert.Contains("\"All users\",", enrollment, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.BadRequest, badScope.StatusCode);
        Assert.Equal(1, int.Parse(enrollment.Split("\r\n")[1].Split(',')[2].Trim('"'), CultureInfo.InvariantCulture));
    }
}
