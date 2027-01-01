using System.Net;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Broker.Core.Settings;
using Ship.Core.Dock;
using Ship.Portal.Components.Layout;
using Ship.Portal.Embedding;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>SHIP docked in a home portal (the Dock protocol): framing, the manifest, pairing, search and badges.</summary>
public class DockPortalTests
{
    private const string Host = "https://homepage.example.com";
    private const string Console = "https://console.example.com";
    private const string Configured = "https://organizr.example.com";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    private static string PolicyWithHosts(bool consoleHost = true) => $$"""
        { "Admin": { "Group": "SHIP Admins" },
          "Dock": { "Hosts": [
            { "Origin": "{{Host}}", "Name": "HomePort", "Capabilities": [ "theme", "search" ], "AllowConsole": false },
            { "Origin": "{{Console}}", "Capabilities": [ "sections" ], "AllowConsole": {{(consoleHost ? "true" : "false")}} } ] } }
        """;

    private static async Task<HttpResponseMessage> GetAsync(HttpClient client, string path, bool framed = false, string? destination = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
        if ((framed ? "iframe" : destination) is { } dest)
        {
            request.Headers.Add("Sec-Fetch-Dest", dest);
        }

        return await client.SendAsync(request, Ct);
    }

    private static string Csp(HttpResponseMessage response) => Assert.Single(response.Headers.GetValues("Content-Security-Policy"));

    private static string FrameAncestorsOf(HttpResponseMessage response) => Csp(response)[(Csp(response).IndexOf("frame-ancestors", StringComparison.Ordinal) + 16)..];

    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, false)]
    public async Task Pages_lose_the_top_bar_only_when_framed_and_framing_is_allowed(bool allowed, bool framed, bool chromeless)
    {
        using var factory = allowed ? new PortalFactory(("Ship:Hosting:FrameAncestors:0", Configured)) : new PortalFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        using var response = await GetAsync(client, "/forgot-username", framed);
        var page = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(chromeless, page.Contains("data-ship-framed-bar", StringComparison.Ordinal));
        Assert.Equal(chromeless, page.Contains("data-ship-embed=\"framed\"", StringComparison.Ordinal));
        Assert.Equal(!chromeless, page.Contains("class=\"mud-appbar", StringComparison.Ordinal));
        // Inside a frame there's nowhere to install SHIP to and no home portal to go back to.
        Assert.Equal(chromeless, page.Contains("data-enhance-nav=\"false\"", StringComparison.Ordinal));
        // The host's light or dark choice switches palettes in the browser alone, so both are on the page, scoped to it.
        Assert.Equal(chromeless, page.Contains(":is(html[data-ship-host-theme=\"dark\"]){", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("object")]
    [InlineData("embed")]
    [InlineData("frame")]
    public async Task Every_way_of_nesting_a_page_counts_as_framed(string destination)
    {
        using var factory = new PortalFactory(("Ship:Hosting:FrameAncestors:0", Configured));
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/forgot-username", UriKind.Relative));
        request.Headers.Add("Sec-Fetch-Dest", destination);
        using var signIn = new HttpRequestMessage(HttpMethod.Get, new Uri("/signin", UriKind.Relative));
        signIn.Headers.Add("Sec-Fetch-Dest", destination);

        using var response = await client.SendAsync(request, Ct);
        using var password = await client.SendAsync(signIn, Ct);

        Assert.Contains("data-ship-framed-bar", await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.StartsWith(DockRoutes.LauncherPath, password.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_quick_action_never_opens_by_itself_in_a_frame_a_host_pointed_at_it()
    {
        using var factory = new PortalFactory(("Ship:Hosting:FrameAncestors:0", Configured));
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        const string user = "/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11";

        using var framed = await GetAsync(client, user + "?tab=account&DO=unlock", framed: true);
        using var top = await GetAsync(client, user + "?do=unlock");

        Assert.Equal(HttpStatusCode.Redirect, framed.StatusCode);
        Assert.Equal(user + "?tab=account", framed.Headers.Location?.OriginalString);
        Assert.NotEqual(user + "?tab=account", top.Headers.Location?.OriginalString);

        // Never a way off SHIP.
        using var offSiteRequest = new HttpRequestMessage(HttpMethod.Get, new Uri("http://localhost//evil.example/x?do=1"));
        offSiteRequest.Headers.Add("Sec-Fetch-Dest", "iframe");
        using var offSite = await client.SendAsync(offSiteRequest, Ct);
        Assert.Equal("//evil.example/x", offSiteRequest.RequestUri!.AbsolutePath);
        Assert.Equal("/", offSite.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task The_pairing_page_lets_its_form_answer_only_to_the_host_that_asked()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        using var asked = await GetAsync(client, PairingQuery());
        using var forged = await GetAsync(client, PairingQuery(origin: "https://x.example; script-src *"));

        Assert.Contains($"form-action 'self' {Host};", Csp(asked), StringComparison.Ordinal);
        Assert.Contains("form-action 'self';", Csp(forged), StringComparison.Ordinal);
        Assert.Equal("'none'", FrameAncestorsOf(asked));
    }

    [Fact]
    public async Task Every_answer_sends_the_isolation_headers_and_only_the_manifest_and_its_icons_are_shared_with_the_site()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        foreach (var (path, policy) in new[] { ("/forgot-username", "same-origin"), (DockProtocol.ManifestPath, "same-site"), ("/dock/icon.svg", "same-site"), ("/dock/icon-192.png", "same-site"), ("/js/ship.js", "same-origin") })
        {
            using var response = await GetAsync(client, path);
            Assert.True(response.IsSuccessStatusCode, path);
            Assert.Equal("?1", Assert.Single(response.Headers.GetValues("Origin-Agent-Cluster")));
            Assert.Equal("same-origin", Assert.Single(response.Headers.GetValues("Cross-Origin-Opener-Policy")));
            Assert.Equal(policy, Assert.Single(response.Headers.GetValues("Cross-Origin-Resource-Policy")));
            var permissions = Assert.Single(response.Headers.GetValues("Permissions-Policy"));
            Assert.Contains("clipboard-write=(self)", permissions, StringComparison.Ordinal);
            Assert.Contains("camera=()", permissions, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task The_manifest_is_public_valid_against_the_schema_and_matches_the_example()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();

        using var response = await GetAsync(client, DockProtocol.ManifestPath);
        var text = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("*", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
        Assert.Equal("max-age=300", Assert.Single(response.Headers.GetValues("Cache-Control")));
        var manifest = JsonNode.Parse(text)!.AsObject();
        Assert.Empty(DockSchema.Validate(manifest));

        // The example in OwnWaters-Dock (pinned test data) is SHIP's manifest, illustrative since 1.1: it also lists what SHIP plans to serve. Drop
        // those planned parts (remove each from this list as it ships); then only the version and the site's name may differ.
        var example = JsonNode.Parse(File.ReadAllText(DockSchema.DocPath("example-dock-app.json")))!.AsObject();
        Assert.Empty(DockSchema.Validate(example));
        string[] planned = ["badges", "agent"];
        foreach (var name in planned)
        {
            Assert.Null(manifest[name]);
            example.Remove(name);
        }

        // Section icons (1.3) are optional, and SHIP doesn't serve any yet.
        foreach (var section in example["sections"]!.AsArray())
        {
            section!.AsObject().Remove("icon");
        }

        // SHIP has no Home section (framed, Home goes on to another page) and adds My family; the example still shows the
        // older list.
        var sections = example["sections"]!.AsArray();
        sections.Remove(sections.Single(section => section!["id"]!.GetValue<string>() == "home"));
        var me = sections.IndexOf(sections.Single(section => section!["id"]!.GetValue<string>() == "me"));
        sections.Insert(me + 1, manifest["sections"]!.AsArray().Single(section => section!["id"]!.GetValue<string>() == "family")!.DeepClone());

        Assert.Equal("/admin/apps/connect", manifest["manage"]!["apps/connect"]!.GetValue<string>());

        example["capabilities"] = new JsonArray([.. example["capabilities"]!.AsArray().Select(c => c!.GetValue<string>()).Where(c => !planned.Contains(c)).Select(c => (JsonNode?)c)]);
        foreach (var node in new[] { manifest, example })
        {
            node.Remove("version");
            node["name"] = "SHIP";
        }

        Assert.True(JsonNode.DeepEquals(example, manifest), manifest.ToJsonString());
        Assert.Equal(new JsonArray("allow-downloads", "allow-modals").ToJsonString(), manifest["embed"]!["sandbox"]!.ToJsonString());

        // The schema still means something: a path off SHIP is refused, and sandbox tokens a host doesn't know are only ignored.
        var offSite = manifest.DeepClone();
        offSite["pairing"]!["url"] = "//evil.example/connect";
        Assert.NotEmpty(DockSchema.Validate(offSite));
        var newToken = manifest.DeepClone();
        newToken["embed"]!["sandbox"] = new JsonArray("allow-downloads", "allow-something-new");
        Assert.Empty(DockSchema.Validate(newToken));
    }

    [Fact]
    public async Task Frame_ancestors_join_the_configured_origins_and_the_paired_hosts_and_the_console_only_lets_in_hosts_allowed_it()
    {
        var file = new InMemoryPolicyFile(PolicyWithHosts());
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file, factory: new PortalFactory(("Ship:Hosting:FrameAncestors:0", Configured)));
        using var client = portal.CreateBrowser();

        using var selfService = await GetAsync(client, "/forgot-username", framed: true);
        using var console = await GetAsync(client, "/admin/users", framed: true);
        using var settings = await GetAsync(client, "/settings");
        using var wasntMe = await GetAsync(client, "/secure-account?t=abc", framed: true);
        using var pairing = await GetAsync(client, DockRoutes.PairingPath);

        Assert.Equal($"'self' {Configured} {Host} {Console}", FrameAncestorsOf(selfService));
        Assert.False(selfService.Headers.Contains("X-Frame-Options"));
        Assert.Equal($"'self' {Configured} {Console}", FrameAncestorsOf(console));
        Assert.Equal("'self'", FrameAncestorsOf(settings));
        // The "Wasn't me" link's token ends every session for the account: never shown to a host (dock:location).
        Assert.Equal("'self'", FrameAncestorsOf(wasntMe));
        Assert.Equal("'none'", FrameAncestorsOf(pairing));
        Assert.Equal("DENY", Assert.Single(pairing.Headers.GetValues("X-Frame-Options")));
        // The page carries the paired hosts (with what SHIP approved for each) for the handshake.
        var page = await selfService.Content.ReadAsStringAsync(Ct);
        Assert.Contains("data-ship-dock-hosts=", page, StringComparison.Ordinal);
        Assert.Contains(WebUtility.HtmlEncode("\"origin\":\"https://homepage.example.com\",\"capabilities\":[\"theme\",\"search\"]"), page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FrameScope_SelfService_keeps_the_console_out_of_every_frame()
    {
        var file = new InMemoryPolicyFile(PolicyWithHosts());
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file, factory: new PortalFactory(("Ship:Hosting:FrameScope", "SelfService")));
        using var client = portal.CreateBrowser();

        using var console = await GetAsync(client, "/helpdesk", framed: true);
        using var selfService = await GetAsync(client, "/forgot-username", framed: true);

        // No frame may show it: the frame is sent to the page that offers SHIP's own window, not left blank.
        Assert.Equal("/in-own-window?page=%2Fhelpdesk", console.Headers.Location?.OriginalString);
        Assert.Equal($"'self' {Host} {Console}", FrameAncestorsOf(selfService));
    }

    [Fact]
    public async Task FrameScope_SelfService_never_promises_the_console_or_everything_inside_on_the_approval_page()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file, factory: new PortalFactory(("Ship:Hosting:FrameScope", "SelfService")));
        using var browser = await SignInAsync(portal);

        var query = PairingQuery(capabilities: "theme surfaces", surfaces: "account.profile admin.user admin.group");
        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct));
        using var answer = await AnswerAsync(browser, query, DockRoutes.Allow, "theme", "surfaces", "+console", "surface:account.profile", "surface:admin.user", "surface:admin.group");

        // The console's editors are neither offered nor granted: they can't show in a frame here.
        Assert.DoesNotContain("ship-surface-admin-user", page, StringComparison.Ordinal);
        Assert.DoesNotContain("ship-surface-admin-group", page, StringComparison.Ordinal);
        Assert.Contains("ship-surface-account-profile", page, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);
        Assert.DoesNotContain("admin.", answer.Headers.Location?.OriginalString, StringComparison.Ordinal);
        Assert.Contains("SHIP will let it:", page, StringComparison.Ordinal);
        Assert.DoesNotContain("data-ship-requires=\"ship-console\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("id=\"ship-full\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain($"name=\"{DockRoutes.FullAppOfferedField}\"", page, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false, "https://localhost", true)]
    [InlineData(true, "http://ship.example.com", true)]
    [InlineData(true, "http://192.168.1.10", false)]
    public async Task Every_cookie_is_secure_over_https_and_for_an_https_public_address_behind_the_proxy(bool publicUrl, string address, bool secure)
    {
        // Behind the reverse proxy the request reaches SHIP over plain http; for an https PublicUrl's host every cookie is
        // still Secure. Plain http to the LAN address (the proxy is down) keeps working.
        await using var portal = await PortalWithBroker.StartAsync(factory: publicUrl ? new PortalFactory(("Ship:Hosting:PublicUrl", "https://ship.example.com")) : new PortalFactory());
        using var browser = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = false,
            BaseAddress = new Uri(address),
        });

        using var page = await GetAsync(browser, "/signin");
        var html = await page.Content.ReadAsStringAsync(Ct);
        var antiforgery = string.Join(';', page.Headers.GetValues("Set-Cookie"));
        using var signIn = new HttpRequestMessage(HttpMethod.Post, new Uri("/auth/signin", UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(html),
                ["username"] = "jordan.langley",
                ["password"] = FakeDirectory.Password,
            }),
        };
        signIn.Headers.Add("Cookie", antiforgery.Split(';')[0]);
        using var signedIn = await browser.SendAsync(signIn, Ct);
        using var theme = new HttpRequestMessage(HttpMethod.Post, new Uri(ThemePreference.PostPath, UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(html),
                ["mode"] = "dark",
            }),
        };
        theme.Headers.Add("Cookie", antiforgery.Split(';')[0]);
        using var themed = await browser.SendAsync(theme, Ct);

        var cookies = new[] { page, signedIn, themed }.SelectMany(response => response.Headers.TryGetValues("Set-Cookie", out var values) ? values : []).ToList();
        // Secure ones that hold the session or a sign-in step also get the __Host- prefix (see SignInTests).
        var prefix = secure ? "__Host-" : string.Empty;
        Assert.Contains(cookies, cookie => cookie.StartsWith(prefix + "ship.antiforgery=", StringComparison.Ordinal));
        Assert.Contains(cookies, cookie => cookie.StartsWith(prefix + "ship.session=", StringComparison.Ordinal) || cookie.StartsWith(prefix + "ship.signin2", StringComparison.Ordinal));
        Assert.Contains(cookies, cookie => cookie.StartsWith("ship-theme=dark", StringComparison.Ordinal));
        Assert.All(cookies, cookie =>
        {
            var attributes = cookie.Split(';', StringSplitOptions.TrimEntries).Skip(1).Select(attribute => attribute.ToLowerInvariant()).ToList();
            Assert.Equal(secure, attributes.Contains("secure"));
            Assert.Contains(attributes, attribute => attribute is "samesite=lax" or "samesite=strict");
            Assert.DoesNotContain(attributes, attribute => attribute.StartsWith("domain=", StringComparison.Ordinal));
        });
        Assert.All(cookies.Where(cookie => !cookie.StartsWith("ship-theme", StringComparison.Ordinal)), cookie =>
            Assert.Contains("httponly", cookie.ToLowerInvariant(), StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("/signin?returnUrl=%2Fme")]
    [InlineData("/password")]
    [InlineData("/forgot")]
    [InlineData("/register")]
    [InlineData("/set-password?token=abc")]
    [InlineData("/signin/code")]
    [InlineData("/signin?error=admin_reauth_required&returnUrl=%2Fme")]
    public async Task Pages_that_take_a_password_are_never_framed_and_a_frame_gets_a_button_that_opens_them_in_a_popup(string path)
    {
        using var factory = new PortalFactory(("Ship:Hosting:FrameAncestors:0", Configured));
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        using var top = await GetAsync(client, path);
        using var framed = await GetAsync(client, path, framed: true);

        Assert.Equal("'none'", FrameAncestorsOf(top));
        Assert.Equal("DENY", Assert.Single(top.Headers.GetValues("X-Frame-Options")));
        Assert.Equal(HttpStatusCode.Redirect, framed.StatusCode);
        var launcher = framed.Headers.Location!.OriginalString;
        Assert.Equal($"{DockRoutes.LauncherPath}?{DockRoutes.LauncherPageParameter}={Uri.EscapeDataString(path)}", launcher);

        using var page = await GetAsync(client, launcher, framed: true);
        var html = WebUtility.HtmlDecode(await page.Content.ReadAsStringAsync(Ct));
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.DoesNotContain("type=\"password\"", html, StringComparison.Ordinal);
        Assert.Contains("data-ship-popup=", html, StringComparison.Ordinal);
        Assert.Contains("data-ship-popup-reload", html, StringComparison.Ordinal);
        if (path.StartsWith("/signin", StringComparison.Ordinal))
        {
            // Sign-in in the popup ends on the page that tells the frame; the frame then goes where sign-in was meant to lead.
            // Its own parameters come along (a sign-in asked for again still makes Microsoft ask again).
            var error = path.Contains("error=", StringComparison.Ordinal) ? "error=admin_reauth_required&" : string.Empty;
            Assert.Contains($"href=\"/signin?{error}returnUrl={Uri.EscapeDataString(DockRoutes.PopupDonePath)}&ship-popup=1\"", html, StringComparison.Ordinal);
            Assert.Contains(path == "/signin/code" ? "data-ship-popup=\"/\"" : "data-ship-popup=\"/me\"", html, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task The_popups_last_page_tells_the_frame_on_its_own_and_the_launcher_opened_top_level_goes_straight_to_the_page()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var done = await (await GetAsync(client, DockRoutes.PopupDonePath)).Content.ReadAsStringAsync(Ct);
        using var top = await GetAsync(client, $"{DockRoutes.LauncherPath}?page=%2Fpassword", destination: "document");
        using var elsewhere = await GetAsync(client, $"{DockRoutes.LauncherPath}?page=%2F%2Fevil.example");

        Assert.Contains("data-ship-popup-done=\"signin\"", done, StringComparison.Ordinal);
        Assert.Contains("<script src=\"/js/frame.js\"></script>", done, StringComparison.Ordinal);
        Assert.Equal("/password", top.Headers.Location?.PathAndQuery);
        Assert.Equal("/", elsewhere.Headers.Location?.PathAndQuery);
    }

    [Fact]
    public async Task A_portals_credential_free_check_of_the_embed_address_ends_on_a_frameable_page_while_browsers_still_sign_in()
    {
        using var factory = new PortalFactory(("Ship:Hosting:FrameAncestors:0", Configured));
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        // Dock §10: the host follows redirects on SHIP's origin and reads the last answer's frame-ancestors.
        using var check = await GetAsync(client, "/");
        var landing = check.Headers.Location!.OriginalString;
        using var page = await GetAsync(client, landing);
        var html = WebUtility.HtmlDecode(await page.Content.ReadAsStringAsync(Ct));
        using var browser = await GetAsync(client, "/", destination: "document");
        using var unframeable = new PortalFactory();
        using var plain = await GetAsync(unframeable.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false }), "/");

        Assert.Equal($"{DockRoutes.LauncherPath}?{DockRoutes.LauncherPageParameter}=%2Fsignin", landing);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains(Configured, FrameAncestorsOf(page), StringComparison.Ordinal);
        Assert.Contains("data-ship-popup-page=\"/signin\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("type=\"password\"", html, StringComparison.Ordinal);
        Assert.Equal("/signin", browser.Headers.Location?.OriginalString);
        Assert.Equal("/signin", plain.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task The_hosts_check_waits_for_the_paired_hosts_when_only_the_policy_allows_framing()
    {
        var file = new InMemoryPolicyFile(PolicyWithHosts());
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var client = portal.CreateBrowser();

        using var check = await GetAsync(client, "/");
        var landing = check.Headers.Location!.OriginalString;
        using var page = await GetAsync(client, landing);

        Assert.Equal($"{DockRoutes.LauncherPath}?{DockRoutes.LauncherPageParameter}=%2Fsignin", landing);
        Assert.Equal($"'self' {Host} {Console}", FrameAncestorsOf(page));
    }
    internal static string PairingQuery(string origin = Host, string returnUri = Host + "/admin/tabs/dock-return", string state = "s7ate_value-123",
        string capabilities = "theme navigate sections badge search shortcuts", string? surfaces = null) =>
        $"{DockRoutes.PairingPath}?dock=1&host_origin={Uri.EscapeDataString(origin)}&host_name=HomePort&return_uri={Uri.EscapeDataString(returnUri)}" +
        $"&state={Uri.EscapeDataString(state)}&capabilities={Uri.EscapeDataString(capabilities)}" +
        (surfaces is null ? string.Empty : $"&surfaces={Uri.EscapeDataString(surfaces)}");

    internal static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    // Each change to which portals may show SHIP needs a new step-up of its own (Dock 1.6 §12.2): signing in again is one.
    // Tickets keep the sign-in time to the second, so one in the same second would look like the proof already used.
    internal static async Task StepUpAgainAsync(HttpClient browser)
    {
        await Task.Delay(TimeSpan.FromSeconds(1.1), Ct);
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
    }

    internal static async Task<HttpResponseMessage> AnswerAsync(HttpClient browser, string page, string decision, params string[] approve)
    {
        var html = await browser.GetStringAsync(new Uri(page, UriKind.Relative), Ct);
        string Hidden(string name) => WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(html, $"name=\"{name}\" value=\"([^\"]*)\"").Groups[1].Value);
        var form = new List<KeyValuePair<string, string>>
        {
            new("__RequestVerificationToken", PortalWithBroker.AntiforgeryToken(html)),
            new("dock", Hidden("dock")),
            new("host_origin", Hidden("host_origin")),
            new("host_name", Hidden("host_name")),
            new("return_uri", Hidden("return_uri")),
            new("state", Hidden("state")),
            new("capabilities", Hidden("capabilities")),
            new("surfaces", Hidden("surfaces")),
            new(DockRoutes.DecisionField, decision),
        };
        if (Hidden(DockRoutes.FullAppOfferedField) is { Length: > 0 } offered)
        {
            form.Add(new(DockRoutes.FullAppOfferedField, offered));
        }

        form.AddRange(approve.Select(token => token.StartsWith('+') ? new KeyValuePair<string, string>(token[1..], "on")
            : token.StartsWith("tab=", StringComparison.Ordinal) ? new(DockRoutes.TabField, token["tab=".Length..])
            : token.StartsWith("surface:", StringComparison.Ordinal) ? new(DockRoutes.SurfaceField, token["surface:".Length..])
            : new(DockRoutes.ApproveField, token)));
        using var content = new FormUrlEncodedContent(form);
        return await browser.PostAsync(new Uri(DockRoutes.PairingAnswerPath, UriKind.Relative), content, Ct);
    }

    [Theory]
    [InlineData(false, "All")]
    [InlineData(true, "SelfService")]
    public async Task Directory_search_is_promised_and_kept_only_with_the_console_where_it_can_show(bool console, string scope)
    {
        // The portal's search covers the directory only with the console in its frames, so without that it's neither
        // promised on the page nor stored to start working later.
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file, factory: new PortalFactory(("Ship:Hosting:FrameScope", scope)));
        using var browser = await SignInAsync(portal);

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(PairingQuery(), UriKind.Relative), Ct));
        using var answer = await AnswerAsync(browser, PairingQuery(), DockRoutes.Allow, console ? ["search", "+directory", "+console"] : ["search", "+directory"]);

        Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);
        var host = Assert.Single(JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray())!;
        Assert.NotEqual("PagesAndDirectory", (string?)host["Search"]);
        if (scope == "All")
        {
            Assert.Contains("data-ship-requires=\"ship-cap-search ship-cap-directory ship-console\"", page, StringComparison.Ordinal);
        }
        else
        {
            Assert.DoesNotContain("ship-cap-directory", page, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task An_admin_approves_a_subset_and_the_host_is_paired_in_policy_framed_and_sent_back_with_its_state()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var anonymous = portal.CreateBrowser();
        using var signedOut = await GetAsync(anonymous, PairingQuery());
        using var browser = await SignInAsync(portal);

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(PairingQuery(), UriKind.Relative), Ct));
        using var answer = await AnswerAsync(browser, PairingQuery(), DockRoutes.Allow, "theme", "search", "badge", "+directory", "+console", "evil");

        Assert.Equal(HttpStatusCode.Redirect, signedOut.StatusCode);
        Assert.StartsWith("/signin?returnUrl=%2Fconnect%2Fdock%3Fdock%3D1", signedOut.Headers.Location?.PathAndQuery, StringComparison.Ordinal);
        Assert.Contains(Host, page, StringComparison.Ordinal);
        Assert.Contains("Include SHIP in its search", page, StringComparison.Ordinal);
        // The test portal isn't on the host's site, so a new pairing starts with docking only; the admin ticked the console.
        Assert.DoesNotMatch("id=\"ship-console\" name=\"console\" checked", page);
        Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);
        Assert.Equal($"{Host}/admin/tabs/dock-return?state=s7ate_value-123&result=allowed&capabilities=theme%20badge%20search&fullApp=0",
            answer.Headers.Location?.OriginalString);
        var hosts = JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray();
        var host = Assert.Single(hosts)!;
        Assert.Equal(Host, (string?)host["Origin"]);
        Assert.Equal("HomePort", (string?)host["Name"]);
        Assert.Equal("""["theme","badge","search"]""", host["Capabilities"]!.ToJsonString());
        Assert.Equal("PagesAndDirectory", (string?)host["Search"]);
        Assert.True((bool)host["AllowConsole"]!);
        Assert.Equal("jordan.langley", (string?)host["PairedBy"]);
        using var framed = await GetAsync(browser, "/me", framed: true);
        Assert.Contains(Host, FrameAncestorsOf(framed), StringComparison.Ordinal);

        // Unpaired from Settings: the next page can't be framed by it.
        using (var scope = portal.Factory.Services.CreateScope())
        {
            var user = await SignedInUserAsync(portal, scope);
            Assert.True((await scope.ServiceProvider.GetRequiredService<DockPairing>().UnpairAsync(user, Host, Ct)).Saved);
        }

        using var after = await GetAsync(browser, "/me", framed: true);
        Assert.DoesNotContain(Host, FrameAncestorsOf(after), StringComparison.Ordinal);
        Assert.Empty(JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray());
    }

    internal static async Task<System.Security.Claims.ClaimsPrincipal> SignedInUserAsync(PortalWithBroker portal, IServiceScope scope)
    {
        var signIn = (await scope.ServiceProvider.GetRequiredService<Ship.Portal.Broker.BrokerClient>()
            .SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession, Ct)).Value!;
        _ = portal;
        return new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
        [
            new System.Security.Claims.Claim(Ship.Portal.Auth.ShipClaims.Ticket, signIn.Ticket),
            new System.Security.Claims.Claim(Ship.Portal.Auth.ShipClaims.PortalSession, TestBroker.PortalSession),
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Name, "jordan.langley"),
        ], "test"));
    }

    [Fact]
    public async Task A_host_the_back_link_cannot_use_still_pairs_and_is_sent_back()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var browser = await SignInAsync(portal);
        const string local = "http://127.0.0.1:5862";

        using var answer = await AnswerAsync(browser, PairingQuery(local, local + "/cb"), DockRoutes.Allow, "theme");

        Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);
        Assert.Equal($"{local}/cb?state=s7ate_value-123&result=allowed&capabilities=theme&fullApp=0", answer.Headers.Location?.OriginalString);
        Assert.Null(portal.Factory.Services.GetRequiredService<Ship.Portal.Settings.BrandingStore>().Current.HomePortalUrl);
        Assert.Contains(local, file.Read(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_pairing_page_explains_status_and_its_console_limit()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var browser = await SignInAsync(portal);
        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(PairingQuery(capabilities: "status"), UriKind.Relative), Ct));

        Assert.Contains("Read account status", page, StringComparison.Ordinal);
        Assert.Contains("has an authenticator enrolled", page, StringComparison.Ordinal);
        Assert.Contains("its last sign-in date", page, StringComparison.Ordinal);
        Assert.Contains("Other people's status needs the admin console and permission to manage them.", page, StringComparison.Ordinal);
        Assert.Contains("id=\"ship-cap-status\"", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Surfaces_are_approved_one_by_one_stored_and_returned_and_re_approval_starts_from_them()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var browser = await SignInAsync(portal);
        var query = PairingQuery(capabilities: "theme surfaces", surfaces: "admin.user made.up account.profile account.security");

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct));
        using var answer = await AnswerAsync(browser, query, DockRoutes.Allow, "theme", "surfaces", "surface:account.profile", "surface:admin.user",
            "surface:made.up", "+console");


        Assert.Contains("Profile, on HomePort's account page", page, StringComparison.Ordinal);
        Assert.Contains("User actions, in HomePort's user editor", page, StringComparison.Ordinal);
        Assert.DoesNotContain("value=\"made.up\"", page, StringComparison.Ordinal);
        Assert.Equal($"{Host}/admin/tabs/dock-return?state=s7ate_value-123&result=allowed&capabilities=theme%20surfaces&surfaces=account.profile%20admin.user&fullApp=0",
            answer.Headers.Location?.OriginalString);
        var host = Assert.Single(JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray())!;
        Assert.Equal("""["theme","surfaces"]""", host["Capabilities"]!.ToJsonString());
        Assert.Equal("""["account.profile","admin.user"]""", host["Surfaces"]!.ToJsonString());
        var grant = Assert.Single(portal.Factory.Services.GetRequiredService<DockHosts>().Current);
        Assert.Equal(["account.profile", "admin.user"], grant.Surfaces);

        // Asked again: what's approved now starts ticked, the rest unticked.
        await StepUpAgainAsync(browser);
        var again = await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct);
        Assert.Matches("id=\"ship-surface-account-profile\" name=\"surface\" value=\"account.profile\"\\s+checked", again);
        Assert.Matches("id=\"ship-surface-admin-user\" name=\"surface\" value=\"admin.user\"\\s+checked", again);
        Assert.DoesNotMatch("id=\"ship-surface-account-security\" name=\"surface\" value=\"account.security\"\\s+checked", again);

        // Without the surfaces capability approved no surface is, and the return still says so.
        await StepUpAgainAsync(browser);
        using var narrower = await AnswerAsync(browser, query, DockRoutes.Allow, "theme", "surface:account.profile");
        Assert.EndsWith("&capabilities=theme&surfaces=&fullApp=0", narrower.Headers.Location?.OriginalString, StringComparison.Ordinal);
        Assert.Equal("[]", Assert.Single(JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray())!["Surfaces"]!.ToJsonString());

        // admin.user only with the admin console allowed too.
        await StepUpAgainAsync(browser);
        using var noConsole = await AnswerAsync(browser, query, DockRoutes.Allow, "surfaces", "surface:account.security", "surface:admin.user");
        Assert.EndsWith("&capabilities=surfaces&surfaces=account.security&fullApp=0", noConsole.Headers.Location?.OriginalString, StringComparison.Ordinal);

        // A host that doesn't ask for surfaces gets no surfaces parameter back.
        await StepUpAgainAsync(browser);
        using var plain = await AnswerAsync(browser, PairingQuery(capabilities: "theme"), DockRoutes.Allow, "theme");
        Assert.EndsWith("&capabilities=theme&fullApp=0", plain.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_gated_pairing_request_is_denied_at_once_without_showing_the_approval()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var anonymous = portal.CreateBrowser();
        using var browser = await SignInAsync(portal);

        using var signedOut = await GetAsync(anonymous, PairingQuery() + "&gated=1");
        using var admin = await GetAsync(browser, PairingQuery() + "&gated=yes");

        foreach (var answer in new[] { signedOut, admin })
        {
            Assert.True(answer.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.SeeOther, answer.StatusCode.ToString());
            Assert.Equal($"{Host}/admin/tabs/dock-return?state=s7ate_value-123&result=denied", answer.Headers.Location?.OriginalString);
        }

        Assert.DoesNotContain("Dock", file.Read(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cancel_sends_the_state_back_denied_and_pairs_nothing()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var browser = await SignInAsync(portal);

        using var answer = await AnswerAsync(browser, PairingQuery(), DockRoutes.Deny, "theme");

        Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);
        Assert.Equal($"{Host}/admin/tabs/dock-return?state=s7ate_value-123&result=denied", answer.Headers.Location?.OriginalString);
        Assert.DoesNotContain("Dock", file.Read(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{ "Admin": { "Group": "SHIP Admins" } }""")]
    [InlineData("""{ "Admin": { "Group": "SHIP Admins", "ConfirmItsYou": false } }""")]
    public async Task Only_an_admin_with_a_recent_sign_in_can_pair(string policy)
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var file = new InMemoryPolicyFile(policy);
        await using var portal = await PortalWithBroker.StartAsync(portalTime: time, policyFile: file);
        using var browser = await SignInAsync(portal);
        var html = await browser.GetStringAsync(new Uri(PairingQuery(), UriKind.Relative), Ct);

        time.Advance(TimeSpan.FromMinutes(20));
        var stale = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(PairingQuery(), UriKind.Relative), Ct));
        var form = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(html),
            ["dock"] = "1", ["host_origin"] = Host, ["return_uri"] = Host + "/admin/tabs/dock-return", ["state"] = "s7ate_value-123",
            ["capabilities"] = "theme", ["approve"] = "theme", [DockRoutes.DecisionField] = DockRoutes.Allow,
        };
        using var content = new FormUrlEncodedContent(form);
        using var answer = await browser.PostAsync(new Uri(DockRoutes.PairingAnswerPath, UriKind.Relative), content, Ct);

        Assert.Contains("connecting a home portal needs a fresh sign-in each time", stale, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
        Assert.StartsWith(DockRoutes.PairingPath, answer.Headers.Location?.OriginalString, StringComparison.Ordinal);
        Assert.DoesNotContain("Dock", file.Read(), StringComparison.Ordinal);

        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Remove(FakeDirectory.Jordan.Sid);
        using var fresh = await SignInAsync(portal);
        var notAdmin = WebUtility.HtmlDecode(await fresh.GetStringAsync(new Uri(PairingQuery(), UriKind.Relative), Ct));
        Assert.Contains("Only SHIP admins can connect a home portal", notAdmin, StringComparison.Ordinal);
        Assert.DoesNotContain("name=\"decision\"", notAdmin, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://homepage.example.com", "https://elsewhere.example.com/back", "Wrong origin")]
    [InlineData("https://homepage.example.com", "https://homepage.example.com/back?x=1", "A query")]
    [InlineData("https://homepage.example.com", "https://homepage.example.com/back#x", "A fragment")]
    [InlineData("https://homepage.example.com", "https://user@homepage.example.com/back", "User info")]
    [InlineData("https://homepage.example.com", "http://homepage.example.com/back", "http for an https host")]
    [InlineData("http://homepage.example.com", "http://homepage.example.com/back", "http on a public name")]
    [InlineData("https://homepage.example.com/path", "https://homepage.example.com/back", "A path in the origin")]
    [InlineData("null", "https://homepage.example.com/back", "The null origin")]
    [InlineData("*", "https://homepage.example.com/back", "A wildcard")]
    public void Pairing_requests_with_a_bad_origin_or_return_address_are_refused(string origin, string returnUri, string why)
    {
        Assert.True(DockPairingRequest.Read("1", origin, "HomePort", returnUri, "state", "theme", out var problem) is null, why);
        Assert.NotNull(problem);
    }

    [Fact]
    public void A_pairing_request_keeps_its_state_and_only_known_capabilities()
    {
        var request = DockPairingRequest.Read("1", "https://HomePage.Example.com/", " Home\u202EPort ", "https://homepage.example.com/cb", "a.b~c-1_2",
            "shortcuts made-up theme theme", out _)!;

        Assert.Equal("https://homepage.example.com", request.Origin);
        Assert.Equal("HomePort", request.Name);
        Assert.Equal(["theme", "shortcuts"], request.Capabilities);
        Assert.Equal("https://homepage.example.com/cb?state=a.b~c-1_2&result=allowed&capabilities=theme&fullApp=0", request.ReturnWith("allowed", ["theme"]));
        Assert.EndsWith("&capabilities=theme&fullApp=1", request.ReturnWith("allowed", ["theme"], fullApp: true), StringComparison.Ordinal);
        Assert.Null(DockPairingRequest.Read("0", "https://homepage.example.com", null, "https://homepage.example.com/cb", "s", null, out _));
        Assert.Null(DockPairingRequest.Read("1", "https://homepage.example.com", null, "https://homepage.example.com/cb", "with space", null, out _));
        Assert.NotNull(DockPairingRequest.Read("1", "http://192.168.1.10:3000", null, "http://192.168.1.10:3000/cb", "s", null, out _));

        // Surfaces: only the ones SHIP offers, in its order, and only with the surfaces capability asked for.
        var withSurfaces = DockPairingRequest.Read("1", Host, null, Host + "/cb", "s", "surfaces", out _)!.WithSurfaces("admin.user Account.Profile x account.profile");
        Assert.Equal(["account.profile", "admin.user"], withSurfaces.Surfaces);
        Assert.Empty(request.WithSurfaces("account.profile").Surfaces);
        Assert.Equal($"{Host}/cb?state=s&result=allowed&capabilities=surfaces&surfaces=admin.user&fullApp=0", withSurfaces.ReturnWith("allowed", ["surfaces"], ["admin.user"]));
        Assert.Equal($"{Host}/cb?state=s&result=denied", withSurfaces.ReturnWith("denied"));
        Assert.Contains("&surfaces=account.profile%20admin.user", withSurfaces.PagePath, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""["account.profile","admin.user"]""", true)]
    [InlineData("""["account.profile","account.profile"]""", false)]
    [InlineData("""["account.made-up"]""", false)]
    [InlineData("""["admin.user"]""", false, false)]
    public void A_hosts_surfaces_are_only_the_ones_SHIP_offers_each_once_and_admin_user_needs_the_console(string surfaces, bool valid, bool console = true)
    {
        var host = new Ship.Broker.Core.Dock.DockHost
        {
            Origin = Host,
            Capabilities = ["surfaces"],
            AllowConsole = console,
            Surfaces = System.Text.Json.JsonSerializer.Deserialize<string[]>(surfaces)!,
        };

        Assert.Equal(valid, !host.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(host)).Any());
    }

    [Fact]
    public async Task Each_surface_page_lets_in_only_the_hosts_granted_it_and_admin_user_only_with_the_console()
    {
        const string Third = "https://family.example.com";
        var file = new InMemoryPolicyFile($$"""
            { "Admin": { "Group": "SHIP Admins" },
              "Dock": { "Hosts": [
                { "Origin": "{{Host}}", "Capabilities": [ "theme", "surfaces" ], "Surfaces": [ "account.profile", "admin.user" ], "AllowConsole": true },
                { "Origin": "{{Console}}", "Capabilities": [ "sections" ], "Surfaces": [ "account.profile" ], "AllowConsole": true },
                { "Origin": "{{Third}}", "Capabilities": [ "surfaces" ], "Surfaces": [ "account.security" ] } ] } }
            """);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file, factory: new PortalFactory(("Ship:Hosting:FrameAncestors:0", Configured)));
        using var client = portal.CreateBrowser();

        using var profile = await GetAsync(client, "/dock/surface/account-profile", framed: true);
        using var security = await GetAsync(client, "/dock/surface/account-security", framed: true);
        using var adminUser = await GetAsync(client, "/dock/surface/admin-user", framed: true);
        using var topLevel = await GetAsync(client, "/dock/surface/account-profile", destination: "document");
        using var probe = await GetAsync(client, "/dock/surface/account-profile");
        using var fetch = await GetAsync(client, "/dock/surface/account-profile", destination: "empty");

        // The surfaces capability and the surface itself; never a host only configured on the container.
        Assert.Equal($"'self' {Host}", FrameAncestorsOf(profile));
        Assert.Equal($"'self' {Third}", FrameAncestorsOf(security));
        Assert.Equal($"'self' {Host}", FrameAncestorsOf(adminUser));
        Assert.Equal("same-origin", Assert.Single(profile.Headers.GetValues("Cross-Origin-Resource-Policy")));
        Assert.Equal(HttpStatusCode.Redirect, topLevel.StatusCode);
        Assert.Equal("/me", topLevel.Headers.Location?.PathAndQuery);
        foreach (var neutral in new[] { probe, fetch })
        {
            Assert.Equal(HttpStatusCode.OK, neutral.StatusCode);
            Assert.Null(neutral.Headers.Location);
            Assert.Equal($"'self' {Host}", FrameAncestorsOf(neutral));
            Assert.Contains("data-ship-surface-content", await neutral.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        }
        var page = await profile.Content.ReadAsStringAsync(Ct);
        Assert.Contains("data-ship-surface=\"account.profile\"", page, StringComparison.Ordinal);
        Assert.Contains(WebUtility.HtmlEncode("[{\"origin\":\"https://homepage.example.com\",\"capabilities\":[\"theme\",\"surfaces\"],\"fullApp\":false}]"), page, StringComparison.Ordinal);
        Assert.DoesNotContain("class=\"ship-framed-bar\"", page, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("account.profile", false, false, true, false, null, null, "Waiting")]
    [InlineData("account.profile", false, true, false, false, null, null, "SignIn")]
    [InlineData("account.profile", false, true, true, false, null, null, "NotAvailable")]
    [InlineData("account.profile", true, false, false, false, null, null, "SignIn")]
    [InlineData("account.profile", true, false, true, false, null, null, "Profile")]
    [InlineData("account.security", true, false, true, false, null, null, "Security")]
    [InlineData("admin.user", true, false, true, true, "6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11", null, "Waiting")]
    [InlineData("admin.user", true, false, true, false, null, true, "Waiting")]
    [InlineData("admin.user", true, false, true, true, null, true, "NotAvailable")]
    [InlineData("admin.user", true, false, true, true, "6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11", false, "NotAvailable")]
    [InlineData("admin.user", true, false, true, true, "6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11", true, "AdminUser")]
    [InlineData("admin.group", true, false, true, false, null, true, "Waiting")]
    [InlineData("admin.group", true, false, true, true, null, true, "NotAvailable")]
    [InlineData("admin.group", true, false, true, true, "6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11", false, "NotAvailable")]
    [InlineData("admin.group", true, false, true, true, "6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11", true, "AdminGroup")]
    public void A_surface_shows_nothing_before_a_granted_welcome_nobodys_data_signed_out_and_a_subject_only_to_admins(
        string surface, bool granted, bool noWelcome, bool signedIn, bool received, string? subject, bool? admin, string expected) =>
        Assert.Equal(expected, Ship.Portal.Components.Pages.DockSurface.Decide(surface, granted, noWelcome, signedIn, received, subject is null ? null : Guid.Parse(subject), admin).ToString());

    [Theory]
    [InlineData("6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11", true)]
    [InlineData("6F1C0D9E-6F0C-4A7E-9A59-1F2D6E8C9B11", false)]
    [InlineData("{6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11}", false)]
    [InlineData("6f1c0d9e6f0c4a7e9a591f2d6e8c9b11", false)]
    [InlineData("00000000-0000-0000-0000-000000000000", false)]
    [InlineData(null, false)]
    public void A_surface_subject_is_only_a_lower_case_objectGUID(string? id, bool valid) =>
        Assert.Equal(valid, DockSurfaceContext.ParseObjectGuid(id) is not null);

    [Theory]
    [InlineData("Home\tPort\r\nHub", "Home Port Hub")]
    [InlineData("Home\vPort\fHub\u0085X", "HomePortHubX")]
    [InlineData("Home\u0000\u007FPort", "HomePort")]
    public void Names_follow_the_dock_text_rule(string text, string expected) =>
        Assert.Equal(expected, DockPairingRequest.Clean(text));

    [Theory]
    [InlineData("/signin", true)]
    [InlineData("/Sign%69n?returnUrl=/", true)]
    [InlineData("/password", true)]
    [InlineData("/set-password?token=x", true)]
    [InlineData("/auth/signout", true)]
    [InlineData("/connect/dock?dock=1", true)]
    [InlineData("/oidc/jwks", true)]
    [InlineData("/.well-known/openid-configuration", true)]
    [InlineData("/settings/Mail", true)]
    [InlineData("/admin/objects/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11/delegate", true)]
    [InlineData("/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11?do=reset", true)]
    [InlineData("/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11?%64o=unlock", true)]
    [InlineData("/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11/copy", true)]
    [InlineData("/admin/new/user", true)]
    [InlineData("/admin/family", true)]
    [InlineData("/secure-account?t=abc", true)]
    [InlineData("/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11", false)]
    [InlineData("/me", false)]
    [InlineData("/people?q=ann", false)]
    public void Hosts_cannot_navigate_to_password_pages_pairing_sign_out_top_level_pages_or_actions(string path, bool refused)
    {
        Assert.Equal(refused, FramePaths.RefusesHostNavigation(path));
    }

    [Fact]
    public void Search_results_are_navigation_only_with_dock_kinds_and_never_actions_pins_or_pages_a_host_cannot_open()
    {
        var id = Guid.NewGuid();
        var items = new List<PaletteItem>
        {
            new(PaletteCatalog.PagesGroup, "My profile", null, "", "/me"),
            new(PaletteCatalog.PagesGroup, "Change password", null, "", "/password"),
            new(PaletteCatalog.PagesGroup, "Mail server", "Settings", "", "/settings/Mail"),
            new(PaletteCatalog.PinnedGroup, "Pinned", null, "", $"/admin/users/{id}"),
            new(PaletteCatalog.ActionsGroup, "Reset password for Ann", "ann", "", PaletteCatalog.ActionHref(id, PaletteUserAction.ResetPassword)),
            new(PaletteCatalog.UsersGroup, "Ann Example", "ann.example · Staff", "", $"/admin/users/{id}"),
            new(PaletteCatalog.GroupsGroup, "Staff", "Groups", "", $"/admin/objects/{id}"),
            new(PaletteCatalog.ComputersGroup, "PC-01", "Computers", "", $"/admin/objects/{id}"),
            new(PaletteCatalog.UsersGroup, new string('x', 60), null, "", "//evil.example/x"),
            new(PaletteCatalog.UsersGroup, "Dot segments", null, "", "/a/..//x.example"),
        };

        var results = FramedSearchResult.From(items, 15);

        Assert.Equal(["page", "user", "group", "device"], results.Select(result => result.Kind));
        Assert.Equal("/me", results[0].Path);
        Assert.All(results, result => Assert.True(result.Label.Length <= DockProtocol.Limits.MaxLabelLength));
        Assert.Single(FramedSearchResult.From(items, 1));
    }

    [Fact]
    public async Task Search_from_a_host_runs_as_the_signed_in_person_so_only_admins_get_directory_results()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup });
        using var scope = portal.Factory.Services.CreateScope();
        var user = await SignedInUserAsync(portal, scope);
        var search = scope.ServiceProvider.GetRequiredService<PaletteSearch>();

        var admin = await search.FindForHostAsync(user, "ann", includeDirectory: true, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Remove(FakeDirectory.Jordan.Sid);
        using var later = portal.Factory.Services.CreateScope();
        var notAdmin = await later.ServiceProvider.GetRequiredService<PaletteSearch>()
            .FindForHostAsync(await SignedInUserAsync(portal, later), "ann", includeDirectory: true, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));

        Assert.Contains(FramedSearchResult.From(admin, 15), result => result.Kind == "user" && result.Label == "Ann Example");
        Assert.DoesNotContain(FramedSearchResult.From(notAdmin, 15), result => result.Kind != "page");
        Assert.NotEmpty(FramedSearchResult.From(admin, 15));
        // The palette offers its quick actions to the admin; a host never gets them.
        Assert.Contains(admin, item => item.Group == PaletteCatalog.ActionsGroup);
        Assert.DoesNotContain(FramedSearchResult.From(admin, 15), result => result.Path.Contains("do=", StringComparison.Ordinal));
    }

    [Fact]
    public void Badges_flag_an_expiring_or_expired_password_and_missing_recovery()
    {
        var now = DateTimeOffset.Parse("2026-12-21T12:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
        Ship.Channel.UserProfile Profile(DateTimeOffset? expires, bool mustChange = false, bool never = false) => new(
            new Ship.Channel.AccountSummary("S-1", "jane", "jane@example.test", "Jane"), "CN=Jane", null, null, null, null, null, null, null, null, null, [],
            null, expires, never, mustChange, null);

        Assert.Equal(new FramedBadge("warning", "Your password expires in 3 days", "password-expiry"), FramedBadge.For(Profile(now.AddDays(2.5)), false, now));
        Assert.Equal("danger", FramedBadge.For(Profile(now.AddDays(-1)), false, now)!.Tone);
        Assert.Equal("danger", FramedBadge.For(Profile(null, mustChange: true), false, now)!.Tone);
        Assert.Equal(new FramedBadge("info", "Set up your security questions", "recovery-missing"), FramedBadge.For(Profile(now.AddDays(60)), true, now));
        Assert.Null(FramedBadge.For(Profile(now.AddDays(-1), never: true), false, now));
        Assert.Null(FramedBadge.For(null, false, now));
    }

    [Theory]
    [InlineData("https://homepage.example.com", "https://homepage.example.com")]
    [InlineData("https://HOMEPAGE.example.com:443/", "https://homepage.example.com")]
    [InlineData("https://homepage.example.com:8443", "https://homepage.example.com:8443")]
    [InlineData("http://192.168.1.10:3000", "http://192.168.1.10:3000")]
    [InlineData("http://127.0.0.1:5862", "http://127.0.0.1:5862")]
    [InlineData("https://bücher.example", "https://xn--bcher-kva.example")]
    [InlineData("http://homepage.example.com", null)]
    [InlineData("https://homepage.example.com/x", null)]
    [InlineData("https://homepage.example.com/?a", null)]
    [InlineData("https://*.example.com", null)]
    [InlineData("null", null)]
    [InlineData("http://[fd00::5]", null)]
    [InlineData("https://[2001:db8::1]", null)]
    public void Dock_host_origins_are_canonical(string value, string? expected) => Assert.Equal(expected, DockOrigin.Parse(value));

    private const string NoStatusHost = "https://other.example.com";

    // HomePort reads status without the console; the console host may read others' too; a third host wasn't granted status.
    private static string PolicyWithStatusHosts() => $$"""
        { "Admin": { "Group": "SHIP Admins" },
          "Dock": { "Hosts": [
            { "Origin": "{{Host}}", "Capabilities": [ "theme", "status" ], "AllowConsole": false },
            { "Origin": "{{Console}}", "Capabilities": [ "status" ], "AllowConsole": true },
            { "Origin": "{{NoStatusHost}}", "Capabilities": [ "theme" ], "AllowConsole": true } ] } }
        """;

    private static async Task<HttpResponseMessage> StatusAsync(HttpClient client, string origin, string query, bool dockHeader = true, string? site = "same-site")
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"{DockStatusEndpoints.Path}?{query}", UriKind.Relative));
        request.Headers.Add("Origin", origin);
        if (dockHeader)
        {
            request.Headers.Add(DockProtocol.RequestHeader, "1");
        }

        if (site is not null)
        {
            request.Headers.Add("Sec-Fetch-Site", site);
        }

        return await client.SendAsync(request, Ct);
    }

    private static async Task<JsonArray> UsersAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        return JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!["users"]!.AsArray();
    }

    private static void AssertCors(HttpResponseMessage response, string? origin)
    {
        if (origin is null)
        {
            Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
            Assert.False(response.Headers.Contains("Access-Control-Allow-Credentials"));
            return;
        }

        Assert.Equal(origin, Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
        Assert.Equal("true", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Credentials")));
        Assert.Contains("Origin", response.Headers.Vary);
    }

    [Theory]
    [InlineData(Host, "GET", "dock-request", true)]
    [InlineData(Console, "GET", "Dock-Request", true)]
    [InlineData(NoStatusHost, "GET", "dock-request", false)]
    [InlineData("https://evil.example.com", "GET", "dock-request", false)]
    [InlineData(Host + "/", "GET", "dock-request", false)]
    [InlineData(Host, "POST", "dock-request", false)]
    [InlineData(Host, "GET", "dock-request,content-type", false)]
    [InlineData(Host, "GET", "", false)]
    public async Task A_status_preflight_answers_only_a_paired_origin_granted_status_for_a_GET_with_the_dock_header(
        string origin, string method, string headers, bool allowed)
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(PolicyWithStatusHosts()));
        using var client = portal.CreateBrowser();
        using var request = new HttpRequestMessage(HttpMethod.Options, new Uri(DockStatusEndpoints.Path, UriKind.Relative));
        request.Headers.Add("Origin", origin);
        request.Headers.Add("Access-Control-Request-Method", method);
        if (headers.Length > 0)
        {
            request.Headers.Add("Access-Control-Request-Headers", headers);
        }

        using var response = await client.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        AssertCors(response, allowed ? origin : null);
        Assert.Equal(allowed, response.Headers.Contains("Access-Control-Allow-Methods"));
        if (allowed)
        {
            Assert.Equal("GET", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Methods")));
            Assert.Equal("Dock-Request", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Headers")));
        }
    }

    [Fact]
    public async Task A_status_read_needs_the_dock_header_a_same_site_request_and_a_session_and_is_rate_limited()
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(PolicyWithStatusHosts()));
        using var anonymous = portal.CreateBrowser();

        using var noHeader = await StatusAsync(anonymous, Host, "ids=self", dockHeader: false);
        using var crossSite = await StatusAsync(anonymous, Host, "ids=self", site: "cross-site");
        using var sameOrigin = await StatusAsync(anonymous, Host, "ids=self", site: "same-origin");
        using var noSite = await StatusAsync(anonymous, Host, "ids=self", site: null);
        using var notGranted = await StatusAsync(anonymous, NoStatusHost, "ids=self");
        using var signedOut = await StatusAsync(anonymous, Host, "ids=self");

        foreach (var refused in new[] { noHeader, crossSite, sameOrigin, noSite })
        {
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            AssertCors(refused, Host);
        }

        Assert.Equal(HttpStatusCode.BadRequest, notGranted.StatusCode);
        AssertCors(notGranted, null);
        Assert.Equal(HttpStatusCode.Unauthorized, signedOut.StatusCode);
        AssertCors(signedOut, Host);
        Assert.Equal("no-store", signedOut.Headers.CacheControl?.ToString());

        using var browser = await SignInAsync(portal);
        for (var i = 0; i < DockStatusLimiter.PermitsPerMinute; i++)
        {
            using var malformed = await StatusAsync(browser, Host, "ids=SELF");
            Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
        }

        using var limited = await StatusAsync(browser, Host, "ids=self");
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        AssertCors(limited, Host);
        Assert.Equal("Retry-After", Assert.Single(limited.Headers.GetValues("Access-Control-Expose-Headers")));
        Assert.True(int.Parse(Assert.Single(limited.Headers.GetValues("Retry-After")), System.Globalization.CultureInfo.InvariantCulture) > 0);
    }

    [Fact]
    public async Task Self_status_is_the_signed_in_persons_own_with_only_the_protocols_fields()
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(PolicyWithStatusHosts()));
        using var browser = await SignInAsync(portal);

        using var response = await StatusAsync(browser, Host, "ids=self");
        AssertCors(response, Host);
        var user = Assert.Single(await UsersAsync(response))!.AsObject();

        Assert.Equal(FakeDirectory.JordanAsTarget.Summary.Id.ToString("D"), user["id"]!.GetValue<string>());
        string[] allowed = ["id", "locked", "lockedUntil", "disabled", "passwordExpiresAt", "mustChangePassword", "recoveryReady", "mfaEnrolled", "lastSignIn", "protected"];
        Assert.All(user.Select(field => field.Key), key => Assert.Contains(key, allowed));
        Assert.False(user["locked"]!.GetValue<bool>());
        Assert.False(user["disabled"]!.GetValue<bool>());
        Assert.False(user["mustChangePassword"]!.GetValue<bool>());
        Assert.Matches("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$", user["passwordExpiresAt"]!.GetValue<string>());
        Assert.Matches("^\\d{4}-\\d{2}-\\d{2}$", user["lastSignIn"]!.GetValue<string>());
    }

    // C12 mfaAvailable: true with a second factor at sign-in, false with none, left out when the settings can't be used.
    [Theory]
    [InlineData("", false)]
    [InlineData(""", "Authenticator": { "Enabled": true }""", true)]
    [InlineData(""", "Authenticator": { "Enabled": true, "SignIn": "RequiredForAdmins", "EnrollmentDeadline": "2099-01-01" }""", true)]
    [InlineData(""", "Authenticator": { "Enabled": true, "SignIn": "Off" }""", false)]
    public async Task Status_says_whether_SHIP_offers_a_second_factor_at_all(string authenticator, bool expected)
    {
        var (portal, _, browser) = await SignedInWithAuthenticatorAsync(authenticator);
        await using var running = portal;
        using var signedIn = browser;

        Assert.Equal(expected, (await StatusAnswerAsync(browser))["mfaAvailable"]?.GetValue<bool>());
    }

    // A broker from before the field (or one that can't tell) sends none, and the portal then leaves it out: unknown.
    [Fact]
    public async Task Status_leaves_mfaAvailable_out_when_the_broker_doesnt_know()
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(StatusPolicy(""", "Authenticator": { "Enabled": true }""")),
            brokerServices: services =>
            {
                services.AddSingleton<Ship.Broker.Core.Authenticator.IAuthenticatorStore>(new FakeAuthenticatorFiles());
                services.AddSingleton<Ship.Broker.Core.Authenticator.IAuthenticatorKey>(new FixedAuthenticatorKey(7));
            },
            wrapBroker: inner => new WithoutMfaAvailable(inner));
        using var browser = await SignInAsync(portal);

        var answer = await StatusAnswerAsync(browser);

        Assert.False(answer.ContainsKey("mfaAvailable"));
        Assert.Single(answer["users"]!.AsArray());
    }

    private sealed class WithoutMfaAvailable(Ship.Channel.IBrokerRequestHandler inner) : Ship.Channel.IBrokerRequestHandler
    {
        public async Task<Ship.Channel.BrokerResponse> HandleAsync(Ship.Channel.BrokerRequest request, CancellationToken cancellationToken)
        {
            var response = await inner.HandleAsync(request, cancellationToken);
            return request.Operation == Ship.Channel.DockOperations.Status && response.PayloadAs<Ship.Channel.DockStatusResult>() is { } result
                ? Ship.Channel.BrokerResponse.Ok(request.Id, new Ship.Channel.DockStatusResult(result.Users))
                : response;
        }
    }

    private static string StatusPolicy(string authenticator) => $$"""
        { "Admin": { "Group": "SHIP Admins" },
          "Dock": { "Hosts": [ { "Origin": "{{Host}}", "Capabilities": [ "status" ] } ] }{{authenticator}} }
        """;

    private static async Task<(PortalWithBroker Portal, InMemoryPolicyFile File, HttpClient Browser)> SignedInWithAuthenticatorAsync(string authenticator)
    {
        var file = new InMemoryPolicyFile(StatusPolicy(authenticator));
        var portal = await PortalWithBroker.StartAsync(policyFile: file, brokerServices: services =>
        {
            services.AddSingleton<Ship.Broker.Core.Authenticator.IAuthenticatorStore>(new FakeAuthenticatorFiles());
            services.AddSingleton<Ship.Broker.Core.Authenticator.IAuthenticatorKey>(new FixedAuthenticatorKey(7));
        });
        return (portal, file, await SignInAsync(portal));
    }

    private static async Task<JsonObject> StatusAnswerAsync(HttpClient browser)
    {
        using var response = await StatusAsync(browser, Host, "ids=self");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var answer = JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!.AsObject();
        Assert.All(answer.Select(field => field.Key), key => Assert.True(key is "users" or "mfaAvailable", key));
        return answer;
    }

    // The Suite's vectors (OwnWaters docs/suite/dock-status-mfa-vectors.json, pinned): SHIP writes the field as each case has it.
    [Fact]
    public void Status_writes_mfaAvailable_as_the_suite_vectors_have_it()
    {
        var file = JsonNode.Parse(File.ReadAllText(InRepository("tests/Ship.Tests/TestData/OwnWaters/dock-status-mfa-vectors.json")))!;
        var cases = file["cases"]!.AsArray();

        Assert.Equal("c12-status-mfa-available", file["profile"]!.GetValue<string>());
        Assert.Equal(3, cases.Count);
        foreach (var vector in cases)
        {
            var expected = vector!["expect"]!["mfaAvailable"]?.GetValue<bool>();
            var written = DockStatusEndpoints.ToJson(new Ship.Channel.DockStatusResult([]) { MfaAvailable = expected });

            Assert.Equal(vector["status"]!.AsObject().ContainsKey("mfaAvailable"), written.ContainsKey("mfaAvailable"));
            Assert.Equal(vector["status"]!["mfaAvailable"]?.GetValue<bool>(), written["mfaAvailable"]?.GetValue<bool>());
        }
    }

    private static string InRepository(string path)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return Path.Combine(directory.FullName, path);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Recovery_readiness_requires_the_global_switch_even_with_mail_and_a_recovery_email(bool enabled)
    {
        var policy = new Dictionary<string, string?>
        {
            ["Admin:Group"] = FakeDirectory.AdminGroup,
            ["Dock:Hosts:0:Origin"] = Host,
            ["Dock:Hosts:0:Capabilities:0"] = "status",
            ["Recovery:Enabled"] = enabled ? "true" : "false",
        };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy,
            brokerServices: services => services.AddSingleton<Ship.Broker.Core.IBrokerMailer>(new FakeMailer()));
        using var browser = await SignInAsync(portal);
        using var response = await StatusAsync(browser, Host, "ids=self");
        var user = Assert.Single(await UsersAsync(response))!.AsObject();

        Assert.Equal(enabled, user["recoveryReady"]!.GetValue<bool>());
    }

    [Fact]
    public async Task A_lockout_ends_when_it_began_plus_the_duration_that_applies_and_is_left_out_when_that_is_unknown()
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(PolicyWithStatusHosts()));
        using var browser = await SignInAsync(portal);
        var bob = FakeDirectory.LockedBob.Summary.Id;
        var since = FakeDirectory.LockedBob.LockedOutSince!.Value;

        async Task<JsonObject> BobAsync()
        {
            using var response = await StatusAsync(browser, Console, $"ids={bob:D}");
            return Assert.Single(await UsersAsync(response))!.AsObject();
        }

        // The domain's 2 hours when no fine-grained policy applies.
        var domain = await BobAsync();
        Assert.True(domain["locked"]!.GetValue<bool>());
        Assert.Equal(since.AddHours(2), DateTimeOffset.Parse(domain["lockedUntil"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture), TimeSpan.FromSeconds(1));

        // A policy that applies sets its own duration, whatever the domain says.
        portal.Directory.AddPasswordSettings(990, "Short lockouts", 1, (PasswordSettingsText.LockoutDuration, "-36000000000"));
        portal.Directory.Object(bob).Values[PasswordSettingsText.Resultant] = ["CN=Short lockouts," + FakeDirectory.PasswordSettingsContainerDn];
        var own = await BobAsync();
        Assert.Equal(since.AddHours(1), DateTimeOffset.Parse(own["lockedUntil"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture), TimeSpan.FromSeconds(1));

        // Until an admin unlocks it, or a policy that applies but can't be read: no end is given, never the domain's.
        portal.Directory.Object(bob).Values[PasswordSettingsText.Resultant] = ["CN=Gone," + FakeDirectory.PasswordSettingsContainerDn];
        var unreadable = await BobAsync();
        portal.Directory.AddPasswordSettings(991, "Until unlocked", 2, (PasswordSettingsText.LockoutDuration, long.MinValue.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        portal.Directory.Object(bob).Values[PasswordSettingsText.Resultant] = ["CN=Until unlocked," + FakeDirectory.PasswordSettingsContainerDn];
        var never = await BobAsync();
        portal.Directory.Object(bob).Values.Remove(PasswordSettingsText.Resultant);
        portal.Directory.DomainLockoutDuration = null;
        var noDomain = await BobAsync();

        Assert.True(unreadable["locked"]!.GetValue<bool>());
        Assert.False(unreadable.ContainsKey("lockedUntil"));
        Assert.False(never.ContainsKey("lockedUntil"));
        Assert.True(noDomain["locked"]!.GetValue<bool>());
        Assert.False(noDomain.ContainsKey("lockedUntil"));
    }

    [Fact]
    public async Task Others_status_needs_someone_who_manages_them_and_a_host_allowed_the_console_and_the_rest_is_absent()
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(PolicyWithStatusHosts()));
        using var browser = await SignInAsync(portal);
        var ann = FakeDirectory.Ann.Summary.Id;
        var bob = FakeDirectory.LockedBob.Summary.Id;
        var query = $"ids={ann:D},{bob:D},{Guid.NewGuid():D}";

        using var console = await StatusAsync(browser, Console, query);
        using var noConsole = await StatusAsync(browser, Host, query);
        var users = await UsersAsync(console);

        Assert.Equal(new[] { ann.ToString("D"), bob.ToString("D") }, users.Select(user => user!["id"]!.GetValue<string>()).Order(StringComparer.Ordinal));
        Assert.True(users.Single(user => user!["id"]!.GetValue<string>() == bob.ToString("D"))!["locked"]!.GetValue<bool>());
        Assert.Empty(await UsersAsync(noConsole));

        // Someone who isn't an admin (or on the helpdesk) sees nobody else, even from the console host.
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        using var notAdmin = await StatusAsync(browser, Console, query);
        Assert.Empty(await UsersAsync(notAdmin));
    }

    [Fact]
    public async Task Helpdesk_batch_status_returns_only_the_in_scope_manageable_account_even_when_other_ids_are_readable()
    {
        var policy = new Dictionary<string, string?>
        {
            ["Admin:Group"] = FakeDirectory.AdminGroup,
            ["Helpdesk:Enabled"] = "true",
            ["Helpdesk:Groups:0"] = FakeDirectory.HelpdeskGroup,
            ["Helpdesk:ScopeOus:0"] = "OU=Staff,DC=example,DC=test",
            ["Dock:Hosts:0:Origin"] = Host,
            ["Dock:Hosts:0:Capabilities:0"] = "status",
            ["Dock:Hosts:1:Origin"] = Console,
            ["Dock:Hosts:1:Capabilities:0"] = "status",
            ["Dock:Hosts:1:AllowConsole"] = "true",
        };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        var directory = portal.Directory;
        var admin = directory.Add("1502", "alex.admin", "alex@personal.example");
        var kim = directory.Add("1500", "kim.helpdesk", "kim@personal.example");
        directory.GroupMembers[FakeDirectory.AdminGroup] = [admin.Sid];
        directory.GroupMembers[FakeDirectory.HelpdeskGroup] = [kim.Sid, FakeDirectory.Jordan.Sid];

        directory.AddHelpdeskTarget(FakeDirectory.Ann, "ann@personal.example");
        var bob = FakeDirectory.LockedBob with { DistinguishedName = "CN=Bob Locked,OU=Elsewhere,DC=example,DC=test" };
        directory.UpdateAdminUser(bob.Summary.Id, _ => bob);
        directory.AddHelpdeskTarget(bob, "bob@personal.example");
        directory.AddHelpdeskTarget(FakeDirectory.ProtectedDana, "dana@personal.example");
        directory.AddHelpdeskTarget(FakeDirectory.JordanAsTarget, FakeDirectory.JordanRecoveryEmail, groups: [FakeDirectory.DomainUsers, FakeDirectory.Helpdesk]);
        // Reuse the fixture ID for an ordinary account whose membership can't be read.
        var unreadable = FakeDirectory.Krbtgt with
        {
            Summary = FakeDirectory.Krbtgt.Summary with
            {
                Sid = "S-1-5-21-100-200-300-2004",
                DisplayName = "Unreadable Membership",
                SamAccountName = "unreadable.membership",
                UserPrincipalName = "unreadable.membership@example.test",
                Mail = "unreadable.membership@example.test",
                Enabled = true,
                IsProtected = false,
            },
            DistinguishedName = "CN=Unreadable Membership,OU=Staff,DC=example,DC=test",
        };
        directory.UpdateAdminUser(unreadable.Summary.Id, _ => unreadable);
        directory.AddHelpdeskTarget(unreadable, "unreadable@personal.example");
        directory.Recovery[unreadable.Summary.Sid] = ("unreadable@personal.example", 0, null);

        using var adminBrowser = portal.CreateBrowser();
        using var adminSignIn = await PortalWithBroker.PostSignInAsync(adminBrowser, admin.SamAccountName, FakeDirectory.Password);
        using var helpdeskBrowser = portal.CreateBrowser();
        using var helpdeskSignIn = await PortalWithBroker.PostSignInAsync(helpdeskBrowser, kim.SamAccountName, FakeDirectory.Password);
        Assert.Equal(HttpStatusCode.Redirect, adminSignIn.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, helpdeskSignIn.StatusCode);
        var ann = FakeDirectory.Ann.Summary.Id;
        var dana = FakeDirectory.ProtectedDana.Summary.Id;
        var jordan = FakeDirectory.JordanAsTarget.Summary.Id;
        var query = $"ids={unreadable.Summary.Id:D},{ann:D},{dana:D},{bob.Summary.Id:D},{jordan:D},{Guid.NewGuid():D}";

        // The same IDs are readable to an admin, including the two whose protection is known or can't be checked.
        using var adminResponse = await StatusAsync(adminBrowser, Console, query);
        var adminUsers = await UsersAsync(adminResponse);
        Assert.Equal(new[] { ann, bob.Summary.Id, dana, unreadable.Summary.Id, jordan }.Select(id => id.ToString("D")).Order(StringComparer.Ordinal),
            adminUsers.Select(user => user!["id"]!.GetValue<string>()).Order(StringComparer.Ordinal));
        Assert.True(adminUsers.Single(user => user!["id"]!.GetValue<string>() == bob.Summary.Id.ToString("D"))!["locked"]!.GetValue<bool>());
        Assert.True(adminUsers.Single(user => user!["id"]!.GetValue<string>() == dana.ToString("D"))!["protected"]!.GetValue<bool>());
        Assert.True(adminUsers.Single(user => user!["id"]!.GetValue<string>() == unreadable.Summary.Id.ToString("D"))!["protected"]!.GetValue<bool>());

        using var helpdeskResponse = await StatusAsync(helpdeskBrowser, Console, query);
        var allowed = Assert.Single(await UsersAsync(helpdeskResponse))!.AsObject();
        Assert.Equal(ann.ToString("D"), allowed["id"]!.GetValue<string>());
        Assert.False(allowed["locked"]!.GetValue<bool>());
        Assert.False(allowed["protected"]!.GetValue<bool>());

        using var noConsole = await StatusAsync(helpdeskBrowser, Host, query);
        Assert.Empty(await UsersAsync(noConsole));
    }

    [Theory]
    [InlineData(100, HttpStatusCode.OK)]
    [InlineData(101, HttpStatusCode.BadRequest)]
    public async Task A_status_read_takes_at_most_100_ids(int count, HttpStatusCode expected)
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(PolicyWithStatusHosts()));
        using var browser = await SignInAsync(portal);

        using var response = await StatusAsync(browser, Console, "ids=" + string.Join(',', Enumerable.Range(1, count).Select(i => $"00000000-0000-0000-0000-{i:D12}")));

        Assert.Equal(expected, response.StatusCode);
    }

    [Theory]
    [InlineData("ids=")]
    [InlineData("ids=self,00000000-0000-0000-0000-000000000001")]
    [InlineData("ids=00000000-0000-0000-0000-00000000000A")]
    [InlineData("ids=00000000-0000-0000-0000-000000000000")]
    [InlineData("ids=self&extra=1")]
    [InlineData("ids=self&ids=self")]
    [InlineData("")]
    public void Malformed_status_ids_are_refused(string query) =>
        Assert.Null(DockStatusEndpoints.ParseIds(new Microsoft.AspNetCore.Http.QueryCollection(Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(query))));
}
