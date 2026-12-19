using System.Globalization;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Queries;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class QueriesPortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "josh.lovelace", FakeDirectory.Password)).Dispose();
        return browser;
    }

    [Fact]
    public void A_selection_is_frozen_while_results_load_and_belongs_to_one_run_of_one_query()
    {
        static AdminObjectSummary Item(string name) => new(Guid.NewGuid(), AdminObjectKind.User, name, $"CN={name},DC=example,DC=test", "example.test");
        var selection = new QuerySelection(max: 2);
        var (ann, bob, cat) = (Item("Ann"), Item("Bob"), Item("Cat"));
        selection.Loading("stale-users\ndays=30", run: 0);

        // Old rows are still on screen while the first results load.
        Assert.False(selection.Add(ann));
        selection.Loaded();
        Assert.True(selection.Add(ann));
        Assert.True(selection.Add(bob));
        Assert.False(selection.Add(cat));

        // Another page of the same results keeps it, and nothing changes while that page loads.
        selection.Loading("stale-users\ndays=30", run: 0);
        selection.Remove(ann.Id);
        selection.Clear();
        Assert.Equal(2, selection.Count);
        selection.Loaded();

        // Running it again, or with another parameter, empties it.
        selection.Loading("stale-users\ndays=30", run: 1);
        Assert.Equal(0, selection.Count);
        selection.Loaded();
        Assert.True(selection.Add(cat));
        selection.Loading("stale-users\ndays=60", run: 1);
        Assert.Empty(selection.Items);
    }

    [Fact]
    public void Parameters_edited_but_not_run_are_told_apart_from_the_results_shown()
    {
        AdminQueryParameter[] parameters = [new("days", "Days without a sign-in", AdminQueryParameterType.Days, "90", 1, 3650)];
        var ran90 = QuerySpec.BuiltIn("stale-users", new Dictionary<string, string> { ["days"] = "90" });

        var edited = Ship.Portal.Components.Pages.Admin.QueryRun.PendingChanges(parameters, new Dictionary<string, string> { ["days"] = "180" }, ran90);
        var same = Ship.Portal.Components.Pages.Admin.QueryRun.PendingChanges(parameters, new Dictionary<string, string> { ["days"] = " 90 " }, ran90);
        // An empty field runs with the default, which is what's shown.
        var cleared = Ship.Portal.Components.Pages.Admin.QueryRun.PendingChanges(parameters, new Dictionary<string, string> { ["days"] = "" }, ran90);

        Assert.Equal([("Days without a sign-in", "90", "180")], edited);
        Assert.Empty(same);
        Assert.Empty(cleared);
    }
    [Fact]
    public async Task Admins_get_the_query_pack_and_results_with_a_download_link()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var bob = portal.Directory.Object(FakeDirectory.LockedBob.Summary.Id);
        bob.Values["lockoutTime"] = [DateTime.UtcNow.AddMinutes(-5).ToFileTimeUtc().ToString(CultureInfo.InvariantCulture)];
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var list = await browser.GetStringAsync(new Uri("/admin/queries", UriKind.Relative), ct);
        var run = await browser.GetStringAsync(new Uri("/admin/queries/run/locked-out-users", UriKind.Relative), ct);
        var stale = await browser.GetStringAsync(new Uri("/admin/queries/run/stale-users?days=30", UriKind.Relative), ct);

        Assert.Contains("href=\"/admin/queries\"", list, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/queries/run/kerberoastable\"", list, StringComparison.Ordinal);
        Assert.Contains("crack the password offline", list, StringComparison.Ordinal);
        Assert.Contains("Bob Locked", run, StringComparison.Ordinal);
        Assert.DoesNotContain("Ann Example", run, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/queries/export?query=locked-out-users\"", run, StringComparison.Ordinal);
        Assert.Contains(portal.Directory.QuerySearches, search => search.LdapFilter.Contains("lastLogonTimestamp<=", StringComparison.Ordinal));
        Assert.Contains("value=\"30\"", stale, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Exports_are_csv_that_spreadsheets_cannot_run()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.AddQueryUser(1, "=HYPERLINK(\"http://evil\")", "svc.evil", values: [("servicePrincipalName", "+cmd/evil")]);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var response = await browser.GetAsync(new Uri("/admin/queries/export?query=kerberoastable", UriKind.Relative), ct);
        var csv = await response.Content.ReadAsStringAsync(ct);
        var custom = Link(portal, FakeDirectory.Josh.Sid, new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("sAMAccountName", AdminQueryOperator.Is, "svc.evil")]));
        var customCsv = await browser.GetStringAsync(new Uri(custom, UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/csv", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString(), StringComparison.Ordinal);
        Assert.StartsWith("\"Name\",\"Type\",\"Username\"", csv.TrimStart('\uFEFF'), StringComparison.Ordinal);
        Assert.Contains("\"'=HYPERLINK(\"\"http://evil\"\")\",\"User\",\"svc.evil\"", csv, StringComparison.Ordinal);
        Assert.Contains("\"'+cmd/evil\"", csv, StringComparison.Ordinal);
        Assert.Contains("svc.evil", customCsv, StringComparison.Ordinal);
    }

    /// <summary>A builder definition's download link, made the way the results page makes it for the admin with <paramref name="sid"/>.</summary>
    private static string Link(PortalWithBroker portal, string sid, params AdminQueryGroup[] groups) =>
        portal.Factory.Services.GetRequiredService<QueryExportLinks>().UrlFor(
            new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity([new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, sid)], "test")),
            QuerySpec.Builder(new AdminCustomQuery(AdminQueryObjectKind.Users, AdminQueryMatch.All, groups)));

    [Fact]
    public async Task A_builder_query_of_any_length_downloads_through_a_short_link_only_for_the_admin_it_was_made_for()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.AddQueryUser(1, "Long Query", "svc.long");
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        // Far more than fits in a URL as the definition itself.
        var conditions = Enumerable.Range(0, 9)
            .Select(group => new AdminQueryGroup(AdminQueryMatch.All, [.. Enumerable.Range(0, 10).Select(i =>
                new AdminQueryCondition("description", AdminQueryOperator.IsNot, new string((char)('a' + i), 200) + group.ToString(CultureInfo.InvariantCulture)))]))
            .Append(new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("sAMAccountName", AdminQueryOperator.Is, "svc.long")]))
            .ToArray();
        var mine = Link(portal, FakeDirectory.Josh.Sid, conditions);
        var again = Link(portal, FakeDirectory.Josh.Sid, conditions);
        var theirs = Link(portal, "S-1-5-21-100-200-300-9999", conditions);

        var csv = await browser.GetStringAsync(new Uri(mine, UriKind.Relative), ct);
        using var refused = await browser.GetAsync(new Uri(theirs, UriKind.Relative), ct);
        using var unknown = await browser.GetAsync(new Uri(QueryEndpoints.LinkUrl("not-a-link"), UriKind.Relative), ct);

        Assert.True(mine.Length < 200, mine);
        Assert.Equal(mine, again);
        Assert.Contains("svc.long", csv, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.Single(portal.Directory.QuerySearches);
    }

    [Fact]
    public void A_builder_link_asked_for_again_is_renewed_and_one_never_asked_for_again_expires()
    {
        // The results page asks for the link each time Export is clicked, so a query run again an hour later still downloads.
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.Parse("2026-12-18T12:00:00Z", CultureInfo.InvariantCulture));
        var links = new QueryExportLinks(time);
        var josh = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            [new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, FakeDirectory.Josh.Sid)], "test"));
        QuerySpec Spec(string sam) => QuerySpec.Builder(new AdminCustomQuery(AdminQueryObjectKind.Users, AdminQueryMatch.All,
            [new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("sAMAccountName", AdminQueryOperator.Is, sam)])]));
        static string Token(string url) => url[(url.IndexOf("link=", StringComparison.Ordinal) + "link=".Length)..];

        var renewed = links.UrlFor(josh, Spec("ann.example"));
        var once = links.UrlFor(josh, Spec("bob.locked"));
        time.Advance(QueryExportLinks.Lifetime - TimeSpan.FromMinutes(1));
        Assert.Equal(renewed, links.UrlFor(josh, Spec("ann.example")));
        time.Advance(TimeSpan.FromMinutes(2));

        Assert.NotNull(links.Find(josh, Token(renewed)));
        Assert.Null(links.Find(josh, Token(once)));
    }

    [Fact]
    public async Task The_editor_shows_a_saved_query_it_asks_the_broker_for_since_the_catalog_lists_it_without()
    {
        var store = new Ship.Broker.Core.Queries.InMemorySavedQueryStore();
        using (var saved = new Ship.Broker.Core.Queries.SavedQueries(store, TimeProvider.System))
        {
            await saved.SaveAsync(FakeDirectory.Josh, null, "Night shift", null, false, new AdminCustomQuery(AdminQueryObjectKind.Users, AdminQueryMatch.All,
                [new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("description", AdminQueryOperator.Contains, "night-shift-marker")])]), TestContext.Current.CancellationToken);
        }

        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy,
            brokerServices: services => services.AddSingleton<Ship.Broker.Core.Queries.ISavedQueryStore>(store));
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        var list = await browser.GetStringAsync(new Uri("/admin/queries", UriKind.Relative), ct);
        var id = System.Text.RegularExpressions.Regex.Match(list, "/admin/queries/saved/([0-9a-f-]{36})").Groups[1].Value;

        var editor = await browser.GetStringAsync(new Uri($"/admin/queries/edit/{id}", UriKind.Relative), ct);

        Assert.Contains("night-shift-marker", editor, StringComparison.Ordinal);
        Assert.Contains("Night shift", editor, StringComparison.Ordinal);

        // The query is handed to the interactive page with the rest of its state, so it isn't asked for again (and the form
        // isn't shown empty) once the page is live.
        Assert.Contains("night-shift-marker", PersistedState(portal, editor), StringComparison.Ordinal);
    }

    /// <summary>The component state a prerendered page hands to its interactive session, as text.</summary>
    private static string PersistedState(PortalWithBroker portal, string html)
    {
        var match = System.Text.RegularExpressions.Regex.Match(html, "<!--Blazor-Server-Component-State:(?<state>[^-]+)-->");
        Assert.True(match.Success, "The page persisted no component state.");
        var protector = Microsoft.AspNetCore.DataProtection.DataProtectionCommonExtensions.CreateProtector(
            portal.Factory.Services.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(), "Microsoft.AspNetCore.Components.Server.State");
        var json = Microsoft.AspNetCore.DataProtection.DataProtectionCommonExtensions.Unprotect(protector, match.Groups["state"].Value);
        var entries = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, byte[]>>(json)!;
        return string.Join("\n", entries.Values.Select(System.Text.Encoding.UTF8.GetString));
    }

    [Fact]
    public async Task An_export_cut_off_at_the_most_a_query_looks_at_says_so_in_its_file_name()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?>(AdminPolicy) { ["Queries:MaxResults"] = "100" });
        portal.Directory.AddBigGroup(150);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        var members = Link(portal, FakeDirectory.Josh.Sid, new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("name", AdminQueryOperator.StartsWith, "Member")]));
        var some = Link(portal, FakeDirectory.Josh.Sid, new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("name", AdminQueryOperator.StartsWith, "Member 1")]));

        using var cut = await browser.GetAsync(new Uri(members, UriKind.Relative), ct);
        using var whole = await browser.GetAsync(new Uri(some, UriKind.Relative), ct);

        Assert.EndsWith("-incomplete.csv", cut.Content.Headers.ContentDisposition?.FileName?.Trim('"'), StringComparison.Ordinal);
        Assert.DoesNotContain("incomplete", whole.Content.Headers.ContentDisposition?.FileName, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_large_export_is_written_from_the_brokers_parts_as_they_arrive()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy,
            brokerServices: services => services.AddSingleton(provider => new Ship.Broker.Core.Queries.QueryExports(provider.GetRequiredService<TimeProvider>(), 300)));
        for (var i = 1; i <= 40; i++)
        {
            portal.Directory.AddQueryUser(i, $"Service {i:D2}", $"svc.{i:D2}", values: [("servicePrincipalName", $"http/app{i:D2}")]);
        }

        using var browser = await SignInAsync(portal);

        var csv = await browser.GetStringAsync(new Uri("/admin/queries/export?query=kerberoastable", UriKind.Relative), TestContext.Current.CancellationToken);

        var lines = csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(41, lines.Length);
        Assert.Equal(40, lines.Count(line => line.Contains("\"svc.", StringComparison.Ordinal)));
        Assert.Contains("\"Service 40\"", lines[^1], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("\n=1+1", "\"'\n=1+1\"")]
    [InlineData("\r=1+1", "\"'\r=1+1\"")]
    [InlineData("\t@SUM(A1)", "\"'\t@SUM(A1)\"")]
    [InlineData("Plain \"quoted\"", "\"Plain \"\"quoted\"\"\"")]
    public void Csv_cells_that_could_start_a_formula_get_an_apostrophe(string value, string escaped)
    {
        Assert.Equal(escaped, QueryCsv.Escape(value));
    }

    [Theory]
    [InlineData("/admin/queries/export?query=nope", HttpStatusCode.NotFound)]
    [InlineData("/admin/queries/export?query=stale-users&p.days=3", HttpStatusCode.BadRequest)]
    [InlineData("/admin/queries/export?filter=(objectClass=*)", HttpStatusCode.BadRequest)]
    [InlineData("/admin/queries/export?custom=not-json", HttpStatusCode.BadRequest)]
    public async Task Export_links_the_broker_would_refuse_get_a_plain_error(string path, HttpStatusCode status)
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);

        using var response = await browser.GetAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(status, response.StatusCode);
        Assert.Empty(portal.Directory.QuerySearches);
    }

    [Fact]
    public async Task Non_admins_get_no_queries_or_exports()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = "Other Admins" });
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var page = await browser.GetAsync(new Uri("/admin/queries", UriKind.Relative), ct);
        using var export = await browser.GetAsync(new Uri("/admin/queries/export?query=disabled-users", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, page.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, export.StatusCode);
        Assert.Empty(portal.Directory.QuerySearches);
    }

    [Fact]
    public async Task Queries_are_not_offered_where_the_console_cannot_act_as_the_admin()
    {
        // As in direct LDAP mode.
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.ObjectsAvailable = false;
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var page = await browser.GetStringAsync(new Uri("/admin/queries", UriKind.Relative), ct);
        using var export = await browser.GetAsync(new Uri("/admin/queries/export?query=disabled-users", UriKind.Relative), ct);

        Assert.DoesNotContain("href=\"/admin/queries\"", page, StringComparison.Ordinal);
        Assert.Contains("In direct LDAP mode the console manages users only", page, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Forbidden, export.StatusCode);
        Assert.Empty(portal.Directory.QuerySearches);
    }
}
