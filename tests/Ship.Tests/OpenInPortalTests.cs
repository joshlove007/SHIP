using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Ship.Broker.Core.Dock;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Core.Dock;
using Ship.Portal.Embedding;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>"Always open SHIP inside" a paired portal: which page loads go there, and which never do.</summary>
public class OpenInPortalTests
{
    private const string Host = "https://homepage.example.com";
    private const string Other = "https://other.example.com";
    private const string Id = "6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    private static string Policy(string host = """ "OpenInside": true, "AllowConsole": true """) => $$"""
        { "Admin": { "Group": "SHIP Admins" },
          "Dock": { "Hosts": [ { "Origin": "{{Host}}", "Name": "HomePort", "AccountPages": true, {{host}} }, { "Origin": "{{Other}}" } ] } }
        """;

    private static Task<PortalWithBroker> StartAsync(string? policy = null, PortalFactory? factory = null) =>
        PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(policy ?? Policy()), factory: factory);

    private static HttpClient Client(PortalWithBroker portal) =>
        portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });

    private static async Task<HttpResponseMessage> LoadAsync(
        HttpClient client, string path, string? destination = "document", string? mode = "navigate", string? site = "none",
        string? referer = null, string? cookie = null, HttpMethod? method = null, string? purpose = null)
    {
        using var request = new HttpRequestMessage(method ?? HttpMethod.Get, new Uri(path, UriKind.RelativeOrAbsolute));
        foreach (var (name, value) in new[]
                 {
                     ("Sec-Fetch-Dest", destination), ("Sec-Fetch-Mode", mode), ("Sec-Fetch-Site", site), ("Referer", referer),
                     ("Cookie", cookie), ("Sec-Purpose", purpose),
                 })
        {
            if (value is not null)
            {
                request.Headers.Add(name, value);
            }
        }

        var response = await client.SendAsync(request, Ct);
        // The page on the way to the portal: its target stands in for a redirect's Location.
        if (await LeavingToAsync(response) is { } target)
        {
            response.Headers.Location = target;
        }

        return response;
    }

    /// <summary>Where the page on the way to the portal goes on to, or null when the answer isn't that page.</summary>
    internal static async Task<Uri?> LeavingToAsync(HttpResponseMessage response) =>
        response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "text/html" &&
        Refresh.Match(await response.Content.ReadAsStringAsync(Ct)) is { Success: true } refresh
            ? new Uri(WebUtility.HtmlDecode(refresh.Groups[1].Value), UriKind.RelativeOrAbsolute)
            : null;

    private static readonly Regex Refresh = new("<meta http-equiv=\"refresh\" content=\"3;url=([^\"]*)\">", RegexOptions.None, TimeSpan.FromSeconds(1));

    private static bool GoesToPortal(HttpResponseMessage response) =>
        response.Headers.Location?.OriginalString.StartsWith(Host, StringComparison.Ordinal) == true;

    private static IEnumerable<string> SetCookies(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var values) ? values : [];

    [Fact]
    public async Task A_browser_tab_on_an_app_page_goes_to_the_portals_tab_with_that_page()
    {
        await using var portal = await StartAsync();
        using var anonymous = Client(portal);
        using var signedIn = await DockPortalTests.SignInAsync(portal);

        foreach (var page in new[]
                 {
                     "/", "/me", "/people", $"/people/{Id}", "/family", "/helpdesk", "/admin", $"/admin/users/{Id}?tab=account",
                     "/People?q=a%20b%2F%2Fevil.example&page=1", "/admin/activity?from=2026-12-01&outcome=failed",
                 })
        {
            using var response = await LoadAsync(anonymous, page);

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            // The empty fragment keeps the browser from adding the page's own to the portal's address.
            Assert.Equal($"{Host}/tab/SHIP?at={Uri.EscapeDataString(page)}#", response.Headers.Location?.OriginalString);
        }

        using var own = await LoadAsync(signedIn, "/me");
        using var next = await LoadAsync(signedIn, "/me");
        // SHIP's service worker forwards a typed address with no destination, and calls it same-origin.
        using var worker = await LoadAsync(anonymous, "/me", destination: "empty", site: "same-origin");

        // The page right after signing in stays in SHIP, once.
        Assert.False(GoesToPortal(own));
        Assert.True(GoesToPortal(next));
        Assert.True(GoesToPortal(worker));
        Assert.Equal("no-store", worker.Headers.CacheControl?.ToString());
    }

    [Theory]
    [InlineData("/signin")]
    [InlineData("/signin?returnUrl=%2Fme")]
    [InlineData("/signin/code")]
    [InlineData("/signin/setup")]
    [InlineData("/signin/recovery-codes")]
    [InlineData("/password")]
    [InlineData("/forgot")]
    [InlineData("/forgot-username")]
    [InlineData("/register")]
    [InlineData("/set-password?token=abc")]
    [InlineData("/secure-account?token=abc")]
    [InlineData("/setup")]
    [InlineData("/setup/wizard")]
    [InlineData("/in-own-window?page=%2Fpassword")]
    [InlineData("/dock/surface/account-profile")]
    [InlineData("/auth/popup-done")]
    [InlineData("/auth/entra/callback")]
    [InlineData("/oidc/authorize?client_id=homeport")]
    [InlineData("/.well-known/openid-configuration")]
    [InlineData("/.well-known/dock-app.json")]
    [InlineData("/connect/dock")]
    [InlineData("/api/dock/v1/status")]
    [InlineData("/healthz")]
    [InlineData("/metrics")]
    [InlineData("/js/frame.js")]
    [InlineData("/app.css")]
    [InlineData("/manifest.webmanifest")]
    [InlineData("/sw.js")]
    [InlineData("/me/photo")]
    [InlineData("/people/" + Id + "/photo")]
    [InlineData("/me?ship-popup=1")]
    [InlineData("/me?Ship-Popup=1")]
    [InlineData("/settings")]
    [InlineData("/settings/Dock")]
    [InlineData("/settings/Mail")]
    [InlineData("/Sett%69ngs/Dock")]
    [InlineData("/admin/import")]
    [InlineData("/admin/computers/bitlocker")]
    [InlineData("/admin/new/user")]
    [InlineData("/admin/family")]
    [InlineData("/admin/users/" + Id + "/copy")]
    [InlineData("/admin/objects/" + Id + "/delegate")]
    [InlineData("/admin/users/" + Id + "?do=reset")]
    [InlineData("/admin/no-such-page")]
    [InlineData("/no-such-page")]
    [InlineData("/mexico")]
    [InlineData("//evil.example/me")]
    // Secrets never reach the portal's address: only the app pages' own filters go with a page.
    [InlineData("/me?token=abc")]
    [InlineData("/me?t=abc")]
    [InlineData("/?code=abc&state=xyz")]
    [InlineData("/me?state=xyz")]
    [InlineData("/?id_token_hint=abc.def.ghi")]
    [InlineData("/me?ship_reauth=abc")]
    [InlineData("/admin/users/" + Id + "?tab=account&access_token=abc")]
    [InlineData("/people?q=a&To%6Ben=abc")]
    [InlineData("/?returnUrl=%2Fset-password%23token%3Dabc")]
    public async Task Other_pages_and_files_are_never_sent_to_the_portal(string path)
    {
        await using var portal = await StartAsync();
        using var client = Client(portal);

        using var response = await LoadAsync(client, path.StartsWith("//", StringComparison.Ordinal) ? "http://localhost" + path : path);

        Assert.False(GoesToPortal(response), $"{path} went to {response.Headers.Location}");
        Assert.DoesNotContain(SetCookies(response), value => value.StartsWith(OpenInPortal.RedirectedCookie, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("iframe", "navigate", "GET")]
    [InlineData("frame", "navigate", "GET")]
    [InlineData("object", "navigate", "GET")]
    [InlineData("embed", "navigate", "GET")]
    [InlineData("empty", "cors", "GET")]
    [InlineData("empty", "same-origin", "GET")]
    [InlineData("empty", null, "GET")]
    [InlineData("image", "no-cors", "GET")]
    [InlineData(null, null, "GET")]
    [InlineData("document", "navigate", "HEAD")]
    [InlineData("document", "navigate", "POST")]
    public async Task Only_a_browser_tabs_own_page_load_goes(string? destination, string? mode, string method)
    {
        await using var portal = await StartAsync();
        using var client = Client(portal);

        using var response = await LoadAsync(client, "/me", destination, mode, method: new HttpMethod(method));

        Assert.False(GoesToPortal(response));
    }

    [Theory]
    [InlineData(Host + "/", "empty", "same-site", false)]
    [InlineData("http://localhost/admin", "empty", "same-origin", false)]
    [InlineData("http://localhost/me", "document", "same-origin", false)]
    [InlineData(null, "document", "same-origin", false)]
    [InlineData("https://mail.example.net/", "document", "cross-site", true)]
    [InlineData(Other + "/", "empty", "same-site", true)]
    [InlineData(null, "document", "same-site", true)]
    public async Task A_link_on_the_portal_or_on_SHIP_opens_SHIP_itself(string? referer, string destination, string site, bool goes)
    {
        await using var portal = await StartAsync();
        using var client = Client(portal);

        using var response = await LoadAsync(client, "/me", destination, site: site, referer: referer);

        Assert.Equal(goes, GoesToPortal(response));
    }

    [Fact]
    public async Task A_page_asked_for_again_straight_after_is_served_so_the_two_never_loop()
    {
        await using var portal = await StartAsync();
        using var client = Client(portal);

        using var first = await LoadAsync(client, "/me");
        var cookie = Assert.Single(SetCookies(first), value => value.StartsWith(OpenInPortal.RedirectedCookie, StringComparison.Ordinal));
        var pair = cookie.Split(';')[0];
        using var again = await LoadAsync(client, "/me", cookie: pair);
        using var elsewhere = await LoadAsync(client, "/people", cookie: pair);
        using var prefetch = await LoadAsync(client, "/me", purpose: "prefetch;prerender");

        Assert.Contains("max-age=15", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.False(GoesToPortal(again));
        Assert.True(GoesToPortal(elsewhere));
        Assert.True(GoesToPortal(prefetch));
        Assert.DoesNotContain(SetCookies(prefetch), value => value.StartsWith(OpenInPortal.RedirectedCookie, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Where_everything_works_inside_the_portal_every_page_but_signing_in_and_email_links_goes()
    {
        await using var portal = await StartAsync(Policy(""" "OpenInside": true, "AllowConsole": true, "FullApp": true """));
        using var anonymous = Client(portal);
        using var signedIn = await DockPortalTests.SignInAsync(portal);

        foreach (var page in new[]
                 {
                     "/", "/me", "/settings", "/settings/Dock", "/settings/Mail", "/settings/OidcClients", "/setup", "/setup/wizard",
                     "/admin/import", "/admin/computers/bitlocker", "/admin/new/user", "/admin/family", $"/admin/users/{Id}/copy",
                     $"/admin/objects/{Id}/delegate",
                 })
        {
            using var response = await LoadAsync(anonymous, page);

            Assert.Equal($"{Host}/tab/SHIP?at={Uri.EscapeDataString(page)}#", response.Headers.Location?.OriginalString);
        }

        foreach (var page in new[]
                 {
                     "/signin", "/signin/code", "/password", "/forgot", "/forgot-username", "/register", "/set-password?token=abc",
                     "/set-password", "/secure-account?token=abc", "/secure-account", "/dock/surface/account-profile",
                     "/in-own-window?page=%2Fpassword", "/auth/popup-done", "/oidc/authorize?client_id=homeport", "/connect/dock",
                     "/api/dock/v1/status", "/admin/computers/bitlocker?id=abc", "/settings?preview=1", $"/admin/users/{Id}?do=reset",
                     "/settings?t=abc", "/settings?standalone=1",
                 })
        {
            using var response = await LoadAsync(anonymous, page);

            Assert.False(GoesToPortal(response), $"{page} went to {response.Headers.Location}");
        }

        using var first = await LoadAsync(signedIn, "/settings");
        using var settings = await LoadAsync(signedIn, "/settings");
        using var password = await LoadAsync(signedIn, "/password");

        Assert.Equal((false, true, true), (GoesToPortal(first), GoesToPortal(settings), GoesToPortal(password)));
    }

    [Theory]
    [InlineData(""" "AllowConsole": true """, false)]
    [InlineData(""" "FullApp": true """, false)]
    public async Task Settings_stay_in_SHIP_without_everything_and_both_grants(string rest, bool goes)
    {
        await using var portal = await StartAsync(Policy($"\"OpenInside\": true, {rest.Trim()}"));
        using var client = Client(portal);

        using var response = await LoadAsync(client, "/settings/Dock");

        Assert.Equal(goes, GoesToPortal(response));
    }

    [Fact]
    public async Task Standalone_keeps_SHIP_by_itself_until_the_browser_closes()
    {
        await using var portal = await StartAsync();
        using var client = Client(portal);
        const string kept = OpenInPortal.StandaloneCookie + "=1";

        using var asked = await LoadAsync(client, "/?standalone=1");
        using var later = await LoadAsync(client, "/me", cookie: kept);
        using var ended = await LoadAsync(client, "/me?standalone=0", cookie: kept);
        var cookie = Assert.Single(SetCookies(asked), value => value.StartsWith(kept, StringComparison.Ordinal));

        Assert.False(GoesToPortal(asked));
        Assert.DoesNotContain("expires=", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("max-age=", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.False(GoesToPortal(later));
        Assert.True(GoesToPortal(ended));
        Assert.Contains(SetCookies(ended), value => value.StartsWith(OpenInPortal.StandaloneCookie + "=;", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_page_on_the_way_offers_Stay_here_which_keeps_SHIP_by_itself()
    {
        await using var portal = await StartAsync();
        using var client = Client(portal);

        using var leaving = await LoadAsync(client, "/people?q=a&page=1");
        var body = WebUtility.HtmlDecode(await leaving.Content.ReadAsStringAsync(Ct));

        Assert.True(GoesToPortal(leaving));
        Assert.Contains("Opening SHIP in HomePort", body, StringComparison.Ordinal);
        Assert.Contains("<a href=\"/people?q=a&page=1&dock_standalone=1\">Stay here</a>", body, StringComparison.Ordinal);
        Assert.Equal("no-store", leaving.Headers.CacheControl?.ToString());
    }

    [Theory]
    [InlineData("/me?dock_standalone=1")]
    [InlineData("/?dock_standalone=1&standalone=0")]
    public async Task A_visit_marked_dock_standalone_stays_for_the_browser_session(string path)
    {
        await using var portal = await StartAsync();
        using var client = Client(portal);
        const string kept = OpenInPortal.StandaloneCookie + "=1";

        using var asked = await LoadAsync(client, path);
        using var later = await LoadAsync(client, "/people", cookie: kept);
        var cookie = Assert.Single(SetCookies(asked), value => value.StartsWith(kept, StringComparison.Ordinal));

        Assert.False(GoesToPortal(asked));
        Assert.DoesNotContain("expires=", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("max-age=", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.False(GoesToPortal(later));
    }

    [Theory]
    [InlineData(""" "AllowConsole": true """, false, false)]
    [InlineData(""" "OpenInside": false """, false, false)]
    [InlineData(""" "OpenInside": true, "Tab": "//evil.example" """, false, false)]
    [InlineData(""" "OpenInside": true """, true, false)]
    [InlineData(""" "OpenInside": true, "AllowConsole": true """, true, true)]
    public async Task It_is_off_until_turned_on_and_console_pages_go_only_to_a_portal_that_may_show_them(string host, bool me, bool admin)
    {
        await using var portal = await StartAsync(Policy(host));
        using var client = Client(portal);

        using var mine = await LoadAsync(client, "/me");
        using var console = await LoadAsync(client, "/admin");
        using var helpdesk = await LoadAsync(client, "/helpdesk");

        Assert.Equal((me, admin, admin), (GoesToPortal(mine), GoesToPortal(console), GoesToPortal(helpdesk)));
    }

    [Fact]
    public async Task The_stored_tab_is_used_and_FrameScope_keeps_the_console_in_SHIP()
    {
        await using var portal = await StartAsync(
            Policy(""" "OpenInside": true, "AllowConsole": true, "Tab": "/tab/My%20SHIP" """),
            new PortalFactory(("Ship:Hosting:FrameScope", "SelfService")));
        using var client = Client(portal);

        using var mine = await LoadAsync(client, "/me");
        using var console = await LoadAsync(client, "/admin");

        Assert.Equal($"{Host}/tab/My%20SHIP?at=%2Fme#", mine.Headers.Location?.OriginalString);
        Assert.False(GoesToPortal(console));
    }

    [Fact]
    public async Task SHIP_listed_as_its_own_portal_never_redirects_to_itself()
    {
        await using var portal = await StartAsync(factory: new PortalFactory(("Ship:Hosting:PublicUrl", Host)));
        using var client = Client(portal);

        using var response = await LoadAsync(client, "/me");

        Assert.False(GoesToPortal(response));
    }

    [Theory]
    [InlineData("#SHIP", "/tab/SHIP")]
    [InlineData("/#SHIP", "/tab/SHIP")]
    [InlineData("/tab/#SHIP", "/tab/SHIP")]
    [InlineData("  /#SHIP  ", "/tab/SHIP")]
    [InlineData("/tab/SHIP", "/tab/SHIP")]
    [InlineData("/dashboard", "/dashboard")]
    public void A_hash_link_to_a_tab_becomes_its_path(string typed, string expected)
    {
        Assert.Equal(expected, DockTab.Normalize(typed));
        Assert.True(DockTab.IsValid(DockTab.Normalize(typed)));
    }

    [Theory]
    [InlineData("#SHIP")]
    [InlineData("/#SHIP")]
    [InlineData("/tab/#SHIP")]
    public void A_policy_or_the_settings_form_keeps_a_hash_link_as_the_tabs_path(string typed) =>
        Assert.Equal("/tab/SHIP", new DockHost { Tab = typed }.Tab);

    [Theory]
    [InlineData("#")]
    [InlineData("#/tab/SHIP")]
    [InlineData("/#//evil.example")]
    [InlineData("#SHIP?at=x")]
    [InlineData("##SHIP")]
    [InlineData("/tab/SHIP#x")]
    [InlineData("https://evil.example/#SHIP")]
    [InlineData("//evil.example/#SHIP")]
    public void Normalizing_never_lets_through_what_the_rule_refuses(string typed) =>
        Assert.False(DockTab.IsValid(DockTab.Normalize(typed)));

    [Theory]
    [InlineData("/tab/SHIP", true)]
    [InlineData("/", true)]
    [InlineData("/homeport/tab/My%20SHIP", true)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("tab/SHIP", false)]
    [InlineData("//evil.example", false)]
    [InlineData("/tab//SHIP", false)]
    [InlineData("/\\evil.example", false)]
    [InlineData("https://evil.example/tab/SHIP", false)]
    [InlineData("@evil.example", false)]
    [InlineData(".evil.example", false)]
    [InlineData("/tab/SHIP?at=x", false)]
    [InlineData("/tab/SHIP#x", false)]
    [InlineData("/tab/My SHIP", false)]
    [InlineData("/\t/evil.example", false)]
    [InlineData("/tab/SHIP\n", false)]
    [InlineData("/..", false)]
    [InlineData("/tab/../admin", false)]
    [InlineData("/tab/./SHIP", false)]
    [InlineData("/tab/SHIP/.", false)]
    [InlineData("/tab/%2e%2e/admin", false)]
    [InlineData("/tab/%2E./admin", false)]
    [InlineData("/tab/.%2e", false)]
    [InlineData("/tab/%2e", false)]
    [InlineData("/tab/...", true)]
    [InlineData("/tab/.SHIP", true)]
    [InlineData("/tab/SHIP..v2", true)]
    [InlineData("/%2fevil.example", false)]
    [InlineData("/%2Fevil.example", false)]
    [InlineData("/tab/a%2fb", false)]
    [InlineData("/%5cevil.example", false)]
    [InlineData("/tab/%0a", false)]
    [InlineData("/tab/%7F", false)]
    [InlineData("/tab/%00", false)]
    [InlineData("/tab/\u0001", false)]
    [InlineData("/tab/<script>", false)]
    [InlineData("/tab/My%20SHIP", true)]
    public void The_tab_is_only_ever_a_path_on_the_portal(string? tab, bool valid)
    {
        Assert.Equal(valid, DockTab.IsValid(tab));

        var host = new DockHost { Origin = Host, Tab = tab! };
        var problems = host.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(host));
        Assert.Equal(!valid, problems.Any(problem => problem.MemberNames.Contains(nameof(DockHost.Tab))));
    }

    [Fact]
    public void The_tab_may_be_256_characters_and_no_more()
    {
        Assert.True(DockTab.IsValid("/" + new string('a', 255)));
        Assert.False(DockTab.IsValid("/" + new string('a', 256)));
    }

    [Theory]
    [InlineData("/tab/SHIP", true)]
    [InlineData("/tab/../admin", false)]
    [InlineData("/tab/%2E%2e", false)]
    [InlineData("/tab/./x", false)]
    [InlineData("/tab/...", true)]
    [InlineData("/tab//x", false)]
    [InlineData("/%2fevil.example", false)]
    [InlineData("/tab/%5C", false)]
    [InlineData("/tab/%0A", false)]
    [InlineData("/tab/My%20SHIP", true)]
    public void The_forms_pattern_refuses_what_the_server_refuses(string tab, bool valid) =>
        Assert.Equal(valid, System.Text.RegularExpressions.Regex.IsMatch(tab, $"^(?:{DockTab.HtmlPattern})$"));

    [Fact]
    public void Only_one_portal_can_have_it_on()
    {
        var policy = new DockPolicy { Hosts = [new DockHost { Origin = Host, OpenInside = true }, new DockHost { Origin = Other, OpenInside = true }] };

        var problem = Assert.Single(policy.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(policy)));

        Assert.Equal("Hosts[1].OpenInside", Assert.Single(problem.MemberNames));
    }

    [Fact]
    public void A_change_made_in_Settings_is_found_for_the_audit_trail()
    {
        static SettingsSection Section(string hosts) => new(
            "Dock", "Docking", null, 77, "v1",
            [new SettingField { Key = "Hosts", Label = "Paired portals", Kind = SettingKind.GroupList, Value = JsonElement.Parse(hosts) }], []);

        var before = Section($$"""[ { "Origin": "{{Host}}", "OpenInside": true, "Tab": "/tab/SHIP" }, { "Origin": "{{Other}}" } ]""");
        var moved = Section($$"""[ { "Origin": "{{Host}}", "OpenInside": false }, { "Origin": "{{Other}}", "OpenInside": true } ]""");
        var renamed = Section($$"""[ { "Origin": "{{Host}}", "OpenInside": true, "Tab": "/tab/AD" } ]""");

        Assert.Equal([(Host, null), (Other, "/tab/SHIP")], DockPairing.OpenInsideChanges(before, moved));
        Assert.Equal([(Host, "/tab/AD")], DockPairing.OpenInsideChanges(before, renamed));
        Assert.Empty(DockPairing.OpenInsideChanges(before, before));
    }

    [Fact]
    public async Task The_pairing_page_offers_it_off_and_turning_it_on_moves_it_from_another_portal()
    {
        var file = new InMemoryPolicyFile($$"""
            { "Admin": { "Group": "SHIP Admins" }, "Dock": { "Hosts": [ { "Origin": "{{Other}}", "OpenInside": true } ] } }
            """);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var browser = await DockPortalTests.SignInAsync(portal);
        var query = DockPortalTests.PairingQuery();
        JsonNode Paired(string origin) => JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray().Single(host => (string?)host!["Origin"] == origin)!;

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct));
        using var bad = await DockPortalTests.AnswerAsync(browser, query, DockRoutes.Allow, "+openInside", "tab=//evil.example");
        var afterBad = file.Read();
        // Typed as the portal's old hash link: kept as the tab's path.
        using var good = await DockPortalTests.AnswerAsync(browser, query, DockRoutes.Allow, "+openInside", "tab=/#AD");
        await DockPortalTests.StepUpAgainAsync(browser);
        var again = await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct);

        Assert.Contains("Always open SHIP inside HomePort", page, StringComparison.Ordinal);
        Assert.Contains("?standalone=1", page, StringComparison.Ordinal);
        Assert.Matches("id=\"ship-open-inside\" name=\"openInside\"\\s*/?>", page);
        Assert.Matches("name=\"tab\" value=\"/tab/SHIP\"", page);
        // A tab the browser would refuse mustn't stop the admin declining.
        Assert.Matches("value=\"deny\"[^>]*formnovalidate", page);
        Assert.StartsWith(DockRoutes.PairingPath, bad.Headers.Location?.OriginalString, StringComparison.Ordinal);
        Assert.DoesNotContain("HomePort", afterBad, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.SeeOther, good.StatusCode);
        Assert.True((bool)Paired(Host)["OpenInside"]!);
        Assert.Equal("/tab/AD", (string?)Paired(Host)["Tab"]);
        Assert.False((bool)Paired(Other)["OpenInside"]!);
        Assert.Matches("id=\"ship-open-inside\" name=\"openInside\" checked", again);
        using var client = Client(portal);
        using var visit = await LoadAsync(client, "/me");
        Assert.Equal($"{Host}/tab/AD?at=%2Fme#", visit.Headers.Location?.OriginalString);
    }
}
