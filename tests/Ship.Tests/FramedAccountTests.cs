using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Portal.Components.Common;
using Ship.Portal.Components.Layout;
using Ship.Portal.Components.Pages;
using Ship.Portal.Embedding;

namespace Ship.Tests.Hosting;

/// <summary>
/// "Account and password pages" per paired host: which pages each kind of host may frame, the host hint a frame sends with
/// its own navigations, the pairing option and how it's recorded.
/// </summary>
public class FramedAccountTests
{
    private const string Account = "https://account.example.com";
    private const string Both = "https://both.example.com";
    private const string Console = "https://console.example.com";
    private const string Plain = "https://plain.example.com";
    private const string Configured = "https://organizr.example.com";
    private const string UserPath = "/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    // One host of each kind: the account pages only, both, the console only, neither.
    private const string Policy = $$"""
        { "Admin": { "Group": "SHIP Admins" },
          "Dock": { "Hosts": [
            { "Origin": "{{Account}}", "Capabilities": [ "theme" ], "AccountPages": true },
            { "Origin": "{{Both}}", "Capabilities": [ "theme" ], "AllowConsole": true, "AccountPages": true },
            { "Origin": "{{Console}}", "Capabilities": [ "theme" ], "AllowConsole": true },
            { "Origin": "{{Plain}}", "Capabilities": [ "theme" ] } ] } }
        """;

    private static async Task<PortalWithBroker> StartAsync(string policy = Policy, params (string Key, string Value)[] settings)
    {
        var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(policy), factory: new PortalFactory(settings));
        await portal.Factory.Services.GetRequiredService<DockHosts>().RefreshNowAsync();
        return portal;
    }

    private static string AncestorsOf(string csp) => csp[(csp.IndexOf("frame-ancestors", StringComparison.Ordinal) + 16)..];

    private static async Task<HttpResponseMessage> FramedAsync(HttpClient client, string path, string? hint = null, string site = "same-origin")
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
        request.Headers.Add("Sec-Fetch-Dest", "iframe");
        request.Headers.Add("Sec-Fetch-Site", site);
        if (hint is not null)
        {
            request.Headers.Add("Cookie", $"{FrameAncestors.HostHintCookie}={Uri.EscapeDataString(hint)}");
        }

        return await client.SendAsync(request, Ct);
    }

    [Theory]
    [InlineData("/me", "Everyone")]
    [InlineData("/me/photo", "Everyone")]
    [InlineData("/people?q=ann", "Everyone")]
    [InlineData("/signin?returnUrl=%2Fme", "Account")]
    [InlineData("/signin/code", "Account")]
    [InlineData("/Sign%69n", "Account")]
    [InlineData("/password", "Account")]
    [InlineData("/forgot", "Account")]
    [InlineData("/register", "Account")]
    [InlineData("/set-password?token=x", "Account")]
    [InlineData("/admin", "Console")]
    [InlineData(UserPath, "Console")]
    [InlineData("/helpdesk/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11", "Console")]
    [InlineData("/admin/new/user", "AccountConsole")]
    [InlineData(UserPath + "/copy", "AccountConsole")]
    [InlineData("/admin/family", "AccountConsole")]
    [InlineData("/settings/Mail", "AccountConsole")]
    [InlineData("/settings/mail", "AccountConsole")]
    [InlineData("/settings/Recovery?x=1", "AccountConsole")]
    [InlineData("/settings", "FullApp")]
    [InlineData("/settings/general", "FullApp")]
    [InlineData("/settings/Dock", "FullApp")]
    [InlineData("/settings/dock", "FullApp")]
    [InlineData("/settings/Admin", "FullApp")]
    [InlineData("/settings/EntraSignIn", "FullApp")]
    [InlineData("/settings/Authenticator", "FullApp")]
    [InlineData("/settings/AuditForwarding", "FullApp")]
    [InlineData("/settings/Notifications", "FullApp")]
    [InlineData("/settings/broker", "FullApp")]
    [InlineData("/settings/DirectLdap", "FullApp")]
    [InlineData("/settings/import", "FullApp")]
    [InlineData("/settings/SomethingNew", "FullApp")]
    [InlineData("/settings/Mail/extra", "FullApp")]
    [InlineData("/settings/%44ock", "FullApp")]
    [InlineData("/setup", "FullApp")]
    [InlineData("/secure-account?t=abc", "FullApp")]
    [InlineData("/admin/import", "FullApp")]
    [InlineData("/admin/computers/bitlocker", "FullApp")]
    [InlineData("/admin/objects/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11/delegate", "FullApp")]
    [InlineData("/connect/dock?dock=1", "Never")]
    [InlineData("/auth/entra/start", "Never")]
    [InlineData("/auth/entra/callback", "Never")]
    [InlineData("/auth/signin", "Never")]
    public void Every_page_has_one_class_of_host_that_may_frame_it(string path, string expected) =>
        Assert.Equal(expected, FramePaths.ClassOf(path).ToString());

    [Fact]
    public void Every_settings_section_is_either_a_trust_panel_or_explicitly_framable()
    {
        var sections = new[] { typeof(Ship.Broker.Core.Dock.DockPolicy).Assembly, typeof(Ship.Ldap.DirectLdapPolicy).Assembly }
            .SelectMany(assembly => assembly.GetTypes())
            .Where(type => type.GetCustomAttributes(typeof(SettingsSectionAttribute), false).Length > 0)
            .Select(type => (string?)type.GetField("SectionName")?.GetRawConstantValue())
            .Concat([Ship.Core.Mail.MailTemplates.SectionName])
            .Concat(Ship.Portal.Components.Settings.SettingsMenu.KnownKeys)
            .OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        Assert.True(sections.Count > 30, string.Join(", ", sections));
        Assert.All(sections, key => Assert.True(
            FramePaths.TrustSettings.Contains(key, StringComparer.OrdinalIgnoreCase) ^ FramePaths.FramableSettings.Contains(key, StringComparer.OrdinalIgnoreCase), key));
        // The panels that change trust, by name, so one can't slip off the list unnoticed.
        Assert.Equal(["Dock", "Admin", "EntraSignIn", "OidcClients", "Authenticator", "Passkeys", "AuditForwarding", "AdminAlerts", "general", "Notifications", "broker", "DirectLdap", "import", "transfer", "Backup", "BrokerUpdates"], FramePaths.TrustSettings);
    }

    [Theory]
    [InlineData("/password", true, false)]
    [InlineData("/password", false, true)]
    [InlineData("/me", true, false)]
    [InlineData("/me/photo", true, false)]
    [InlineData("/me", false, false)]
    [InlineData("/signin", true, true)]
    [InlineData("/signin/code", true, true)]
    [InlineData("/set-password?token=x", true, true)]
    [InlineData("/register", true, true)]
    [InlineData("/forgot", true, true)]
    [InlineData("/connect/dock", true, true)]
    [InlineData("/auth/signout", true, true)]
    [InlineData("/password?do=reset", true, true)]
    [InlineData("/me?%64o=x", true, true)]
    [InlineData("/admin/new/user", true, true)]
    [InlineData("/settings/Mail", true, true)]
    [InlineData("/admin/family", true, true)]
    public void A_host_allowed_the_account_pages_may_open_change_password_but_never_sign_in_set_password_links_pairing_or_actions(string path, bool accountPages, bool refused) =>
        Assert.Equal(refused, FramePaths.RefusesHostNavigation(path, accountPages));

    [Fact]
    public async Task Each_page_lists_only_the_hosts_allowed_its_class()
    {
        await using var portal = await StartAsync(settings: ("Ship:Hosting:FrameAncestors:0", Configured));
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();
        string For(string path) => AncestorsOf(ancestors.ContentSecurityPolicyFor(path));

        Assert.Equal($"'self' {Configured} {Account} {Both} {Console} {Plain}", For("/me"));
        Assert.Equal($"'self' {Configured} {Both} {Console}", For(UserPath));
        // A configured origin was never paired, so it never gets the pages that take a password.
        Assert.Equal($"'self' {Account} {Both}", For("/password"));
        Assert.Equal($"'self' {Account} {Both}", For("/signin"));
        Assert.Equal($"'self' {Both}", For("/admin/new/user"));
        Assert.Equal($"'self' {Both}", For(UserPath + "/copy"));
        Assert.Equal($"'self' {Both}", For("/admin/family"));
        Assert.Equal($"'self' {Both}", For("/settings/Mail"));
        foreach (var path in new[] { "/settings", "/settings/Dock", "/settings/Admin", "/setup", "/admin/import", "/secure-account" })
        {
            Assert.Equal("'self'", For(path));
        }

        Assert.Equal("'none'", For("/connect/dock"));
        Assert.Equal("'none'", For("/auth/entra/start"));
        Assert.Equal([Account, Both], ancestors.AccountOrigins);
        Assert.Equal([Both], ancestors.AccountConsoleOrigins);
    }

    [Fact]
    public async Task FrameScope_SelfService_still_frames_the_password_pages_but_nothing_that_needs_the_console()
    {
        await using var portal = await StartAsync(settings: ("Ship:Hosting:FrameScope", "SelfService"));
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();

        Assert.Equal($"'self' {Account} {Both}", AncestorsOf(ancestors.ContentSecurityPolicyFor("/password")));
        Assert.Equal("'self'", AncestorsOf(ancestors.ContentSecurityPolicyFor("/admin/new/user")));
        Assert.Equal("'self'", AncestorsOf(ancestors.ContentSecurityPolicyFor("/settings/Mail")));
        Assert.Empty(ancestors.AccountConsoleOrigins);
    }

    [Fact]
    public async Task Without_any_host_allowed_them_the_pages_stay_as_before()
    {
        const string old = $$"""
            { "Admin": { "Group": "SHIP Admins" },
              "Dock": { "Hosts": [ { "Origin": "{{Console}}", "Capabilities": [ "theme" ], "AllowConsole": true } ] } }
            """;
        await using var portal = await StartAsync(old);
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();
        using var client = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });

        using var framed = await FramedAsync(client, "/password", hint: Console);

        Assert.Equal("'none'", AncestorsOf(ancestors.ContentSecurityPolicyFor("/password")));
        Assert.Equal("'self'", AncestorsOf(ancestors.ContentSecurityPolicyFor("/admin/new/user")));
        Assert.Equal("'self'", AncestorsOf(ancestors.ContentSecurityPolicyFor("/settings/Mail")));
        Assert.Equal(HttpStatusCode.Redirect, framed.StatusCode);
        Assert.StartsWith(DockRoutes.LauncherPath, framed.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    [Theory]
    // Path, hint, expected frame-ancestors, and what the page may then offer (console, account, both), and whether the hint counted.
    [InlineData("/password", Both, "'self' " + Both, true, true, true, true)]
    [InlineData("/password", Account, "'self' " + Account, false, true, false, true)]
    [InlineData("/password", Console, "'self' " + Account + " " + Both, false, true, false, false)]
    [InlineData("/password", Plain, "'self' " + Account + " " + Both, false, true, false, false)]
    [InlineData("/password", "https://stranger.example.com", "'self' " + Account + " " + Both, false, true, false, false)]
    [InlineData("/admin/new/user", Both, "'self' " + Both, true, true, true, true)]
    [InlineData("/admin/new/user", Account, "'self' " + Both, true, true, true, false)]
    [InlineData("/admin/new/user", Console, "'self' " + Both, true, true, true, false)]
    [InlineData("/settings/Mail", Both, "'self' " + Both, true, true, true, true)]
    [InlineData(UserPath, Both, "'self' " + Both, true, true, true, true)]
    [InlineData(UserPath, Console, "'self' " + Console, true, false, false, true)]
    [InlineData(UserPath, Account, "'self' " + Both + " " + Console, true, false, false, false)]
    [InlineData("/me", Account, "'self' " + Account, false, true, false, true)]
    [InlineData("/me", Plain, "'self' " + Plain, false, false, false, true)]
    [InlineData("/settings/Dock", Both, "'self'", false, false, false, false)]
    [InlineData("/connect/dock", Both, "'none'", false, false, false, false)]
    public async Task A_frames_host_hint_narrows_the_page_to_that_host_and_never_widens_it(
        string path, string hint, string expected, bool console, bool account, bool both, bool hinted)
    {
        await using var portal = await StartAsync();
        var decision = portal.Factory.Services.GetRequiredService<FrameAncestors>().Decide(path, hint);

        Assert.Equal(expected, AncestorsOf(decision.ContentSecurityPolicy));
        Assert.Equal((console, account, both, hinted), (decision.ConsoleAllowed, decision.AccountAllowed, decision.AccountConsoleAllowed, decision.Hinted));
    }

    [Fact]
    public async Task A_password_page_shows_in_a_frame_only_on_the_frames_own_navigation_with_an_allowed_host()
    {
        await using var portal = await StartAsync();
        using var client = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });

        using var hinted = await FramedAsync(client, "/forgot", hint: Account);
        using var fromHost = await FramedAsync(client, "/forgot", hint: Account, site: "same-site");
        using var noHint = await FramedAsync(client, "/forgot");
        using var otherHost = await FramedAsync(client, "/forgot", hint: Console);
        using var both = await FramedAsync(client, "/settings/Mail", hint: Both);

        Assert.Equal(HttpStatusCode.OK, hinted.StatusCode);
        Assert.Equal($"'self' {Account}", AncestorsOf(Assert.Single(hinted.Headers.GetValues("Content-Security-Policy"))));
        Assert.False(hinted.Headers.Contains("X-Frame-Options"));
        var html = WebUtility.HtmlDecode(await hinted.Content.ReadAsStringAsync(Ct));
        Assert.DoesNotContain("data-ship-popup=", html, StringComparison.Ordinal);
        Assert.Contains("click-guard", html, StringComparison.Ordinal);
        // A host's own load of its frame never reads the hint (another portal's frame may have left it), nor a frame without one.
        foreach (var response in new[] { fromHost, noHint, otherHost })
        {
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.Equal($"{DockRoutes.LauncherPath}?{DockRoutes.LauncherPageParameter}=%2Fforgot", response.Headers.Location?.OriginalString);
        }

        Assert.Equal($"'self' {Both}", AncestorsOf(Assert.Single(both.Headers.GetValues("Content-Security-Policy"))));
    }

    [Fact]
    public async Task The_launcher_and_notices_carry_what_frame_js_needs_and_top_level_pages_get_none_of_it()
    {
        await using var portal = await StartAsync();
        using var client = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });

        using var launcher = await FramedAsync(client, $"{DockRoutes.LauncherPath}?{DockRoutes.LauncherPageParameter}=%2Fpassword", site: "same-site");
        using var top = await client.GetAsync(new Uri("/forgot-username", UriKind.Relative), Ct);
        var html = WebUtility.HtmlDecode(await launcher.Content.ReadAsStringAsync(Ct));
        var plain = await top.Content.ReadAsStringAsync(Ct);

        Assert.Contains($"data-ship-account-origins=\"[\"{Account}\",\"{Both}\"]\"", html, StringComparison.Ordinal);
        Assert.Contains($"data-ship-account-console-origins=\"[\"{Both}\"]\"", html, StringComparison.Ordinal);
        Assert.Contains("data-ship-frame-check=\"account\" data-ship-frame-page=\"/password\"", html, StringComparison.Ordinal);
        Assert.Contains("class=\"ship-frame-decide\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("click-guard", plain, StringComparison.Ordinal);
        Assert.DoesNotContain("data-ship-account-origins", plain, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_host_hint_that_isnt_an_origin_is_ignored()
    {
        await using var portal = await StartAsync();
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();
        using var client = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });

        foreach (var hint in new[] { Account + "/", Account + "/x", "https://ACCOUNT.example.com", Account + "; script-src *", "%E0%A4%A", string.Empty })
        {
            using var response = await FramedAsync(client, "/forgot", hint: hint);
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        }

        Assert.False(ancestors.Decide("/forgot", null).Hinted);
    }

    [Fact]
    public async Task A_Dock_section_with_an_account_pages_value_that_isnt_true_or_false_pairs_nothing()
    {
        await using var portal = await StartAsync($$"""
            { "Admin": { "Group": "SHIP Admins" },
              "Dock": { "Hosts": [ { "Origin": "{{Account}}", "Capabilities": [ "theme" ], "AccountPages": "yes" } ] } }
            """);
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();

        Assert.Empty(ancestors.Origins);
        Assert.Equal("'none'", AncestorsOf(ancestors.ContentSecurityPolicyFor("/password")));
    }

    [Fact]
    public async Task Re_approving_a_paired_host_starts_from_what_it_may_do_now_and_a_denial_keeps_it()
    {
        const string paired = """
            { "Admin": { "Group": "SHIP Admins" },
              "Dock": { "Hosts": [ { "Origin": "https://homepage.example.com", "Name": "HomePort", "Capabilities": [ "theme", "sections" ],
                "Search": "Pages", "AllowConsole": false, "AccountPages": true } ] } }
            """;
        var file = new InMemoryPolicyFile(paired);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var browser = await DockPortalTests.SignInAsync(portal);
        var query = DockPortalTests.PairingQuery(capabilities: "theme sections search") + "&permissions=clipboard-write%20made-up-1%20Bad%3Cb%3E";

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct));
        using var denied = await DockPortalTests.AnswerAsync(browser, query, DockRoutes.Deny, "theme", "search", "+console");
        var afterDenial = file.Read();
        using var narrowed = await DockPortalTests.AnswerAsync(browser, query, DockRoutes.Allow, "theme");

        Assert.Contains("already paired", page, StringComparison.Ordinal);
        Assert.Contains("id=\"ship-cap-theme\" name=\"approve\" value=\"theme\" checked", page, StringComparison.Ordinal);
        Assert.Contains("id=\"ship-cap-sections\" name=\"approve\" value=\"sections\" checked", page, StringComparison.Ordinal);
        // Newly asked for: not decided before, so it starts unticked.
        Assert.DoesNotContain("value=\"search\" checked", page, StringComparison.Ordinal);
        Assert.DoesNotContain("id=\"ship-cap-directory\" name=\"directory\" checked", page, StringComparison.Ordinal);
        Assert.DoesNotContain("id=\"ship-console\" name=\"console\" checked", page, StringComparison.Ordinal);
        Assert.Contains("id=\"ship-account\" name=\"account\" checked", page, StringComparison.Ordinal);
        // The features the portal will delegate are shown, never sent back; malformed tokens are dropped.
        Assert.Contains("This portal will also let SHIP's frame use: Copy to clipboard, made-up-1.", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Bad<b>", page, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.SeeOther, denied.StatusCode);
        Assert.Equal(paired, afterDenial);
        Assert.Equal(HttpStatusCode.SeeOther, narrowed.StatusCode);
        Assert.DoesNotContain("permissions", narrowed.Headers.Location?.OriginalString, StringComparison.Ordinal);
        var host = Assert.Single(JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray())!;
        Assert.Equal("""["theme"]""", host["Capabilities"]!.ToJsonString());
        Assert.False((bool)host["AllowConsole"]!);
        Assert.False((bool)host["AccountPages"]!);
    }

    [Fact]
    public async Task A_page_that_doesnt_say_its_for_a_frame_never_lets_a_host_frame_the_password_or_admin_password_pages()
    {
        await using var portal = await StartAsync();
        using var client = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();

        using var forgot = await client.GetAsync(new Uri("/forgot", UriKind.Relative), Ct);
        using var family = await client.GetAsync(new Uri("/admin/family", UriKind.Relative), Ct);

        Assert.Equal("'none'", AncestorsOf(Assert.Single(forgot.Headers.GetValues("Content-Security-Policy"))));
        Assert.Equal("'self'", AncestorsOf(Assert.Single(family.Headers.GetValues("Content-Security-Policy"))));
        Assert.Equal("'self'", AncestorsOf(ancestors.Decide("/settings/Mail", Both, nested: false).ContentSecurityPolicy));
        // Everything else is as before.
        Assert.Equal($"'self' {Account} {Both} {Console} {Plain}", AncestorsOf(ancestors.Decide("/me", null, nested: false).ContentSecurityPolicy));
        Assert.Equal($"'self' {Both} {Console}", AncestorsOf(ancestors.Decide(UserPath, null, nested: false).ContentSecurityPolicy));
    }

    [Theory]
    [InlineData("clipboard-write", new[] { "clipboard-write" })]
    [InlineData("clipboard-write  clipboard-write publickey-credentials-get", new[] { "clipboard-write", "publickey-credentials-get" })]
    [InlineData("Clipboard-Write -x x_y 9abc ok-1", new[] { "ok-1" })]
    [InlineData("", new string[0])]
    [InlineData(null, new string[0])]
    public void Pairing_permissions_keep_only_well_formed_tokens(string? permissions, string[] expected) =>
        Assert.Equal(expected, DockPairingRequest.ReadPermissions(permissions));

    [Fact]
    public async Task A_second_factor_proven_at_sign_in_counts_as_the_frames_step_up_for_a_few_minutes()
    {
        await using var portal = await StartAsync();
        using var scope = portal.Factory.Services.CreateScope();
        var stepUp = scope.ServiceProvider.GetRequiredService<FramedStepUp>();
        var dialogs = new MudBlazor.DialogService();
        System.Security.Claims.ClaimsPrincipal SignedIn(TimeSpan ago) => new(new System.Security.Claims.ClaimsIdentity(
        [
            new System.Security.Claims.Claim(Ship.Portal.Auth.ShipClaims.MfaAt,
                DateTimeOffset.UtcNow.Add(-ago).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)),
        ], "test"));

        Assert.True(await stepUp.ConfirmAsync(SignedIn(TimeSpan.FromHours(1)), new EmbedStart(false), dialogs, FramedGrant.Framing));
        Assert.True(await stepUp.ConfirmAsync(SignedIn(TimeSpan.FromMinutes(1)), new EmbedStart(true), dialogs, FramedGrant.Framing));
    }

    [Theory]
    [InlineData("https://home.example.com", "ship.example.com", true)]
    [InlineData("https://homepage.example.com", "ship.example.com", true)]
    [InlineData("https://home.other.example", "ship.example.com", false)]
    [InlineData("http://192.168.1.10:3000", "ship.example.com", false)]
    [InlineData("https://192.168.1.10", "192.168.1.10", false)]
    [InlineData("http://home.example.com", "ship.example.com", false)]
    [InlineData("https://home.example.com", "localhost", false)]
    [InlineData("https://unrelated.co.uk", "ship.example.co.uk", false)]
    [InlineData("https://home.example.co.uk", "ship.example.co.uk", true)]
    [InlineData("https://someone.duckdns.org", "ship.duckdns.org", false)]
    [InlineData("https://home.jordan.duckdns.org", "ship.jordan.duckdns.org", true)]
    [InlineData("https://evil.westus.cloudapp.azure.com", "ship.eastus.cloudapp.azure.com", true)]
    [InlineData("https://evil.azurewebsites.net", "ship.azurewebsites.net", false)]
    [InlineData("https://a.eu.ngrok.io", "b.eu.ngrok.io", false)]
    [InlineData("https://x.myqnapcloud.com", "ship.myqnapcloud.com", false)]
    [InlineData("https://unrelated.appspot.com", "ship.appspot.com", false)]
    [InlineData("https://home.lab.example.com", "ship.lab.example.com", true)]
    [InlineData("https://example.com", "ship.example.com", true)]
    [InlineData("https://alice.gitlab.io", "bob.gitlab.io", false)]
    [InlineData("https://alice.uk.com", "bob.uk.com", false)]
    [InlineData("https://home.alice.gitlab.io", "ship.alice.gitlab.io", true)]
    [InlineData("https://alice.synology.me", "bob.synology.me", false)]
    [InlineData("https://home.example.com.", "ship.example.com", false)]
    [InlineData("https://ship.example.com", "ship.example.com", true)]
    [InlineData("https://SHIP.example.com:444", "ship.example.com", true)]
    [InlineData("https://ship.example.com.", "ship.example.com", false)]
    [InlineData("https://ship.example.com", "ship.example.com.", false)]
    [InlineData("https://ship.example.com.", "ship.example.com.", false)]
    [InlineData("https://ship.example.com.", "https://ship.example.com/", false)]
    [InlineData("https://ship.example.com", "https://ship.example.com./", false)]
    [InlineData("https://ship.example.com.", "https://ship.example.com./", false)]
    [InlineData("https://xn--bcher-kva.example", "bücher.example", true)]
    [InlineData("https://ship.example.com", "https://ship.example.com:8443/", true)]
    [InlineData("https://ship.example.com", "http://ship.example.com/", false)]
    [InlineData("http://ship.example.com", "https://ship.example.com/", false)]
    [InlineData("https://localhost", "localhost", false)]
    [InlineData("https://[::1]", "[::1]", false)]
    [InlineData("not a uri", "ship.example.com", false)]
    [InlineData("https://ship.example.com", "", false)]
    public void Account_pages_start_ticked_only_for_an_https_dns_name_on_the_same_site(string host, string app, bool ticked) =>
        Assert.Equal(ticked, ConnectDock.AccountPagesByDefault(host, app, Ship.Tests.Dock.PublicSuffixesTests.InsideTheList));

    [Theory]
    [InlineData("https://home.example.com", "https://ship.example.com/", "example.com")]
    [InlineData("https://home.example.co.uk", "https://ship.example.co.uk/", "example.co.uk")]
    [InlineData("https://ship.example.com", "https://ship.example.com/", null)]
    [InlineData("https://example.com", "https://ship.example.com/", null)]
    [InlineData("https://home.example.com", "https://ship.other.com/", null)]
    [InlineData("https://home.com", "https://ship.com/", null)]
    [InlineData("http://home.example.com", "https://ship.example.com/", null)]
    [InlineData("https://192.168.1.10", "https://192.168.1.11/", null)]
    public void The_warning_names_a_parent_only_when_both_sit_under_one(string host, string app, string? parent) =>
        Assert.Equal(parent, ConnectDock.SharedParent(host, app, Ship.Tests.Dock.PublicSuffixesTests.InsideTheList));

    [Fact]
    public void An_outdated_list_never_names_a_shared_suffix_in_the_warning()
    {
        Assert.Equal("example.com", ConnectDock.SharedParent("https://home.example.com", "https://ship.example.com/", Ship.Tests.Dock.PublicSuffixesTests.DaysAfterTheList(365)));
        Assert.Null(ConnectDock.SharedParent("https://home.example.com", "https://ship.example.com/", Ship.Tests.Dock.PublicSuffixesTests.DaysAfterTheList(366)));
    }

    [Theory]
    [InlineData("https://alice.gitlab.io", "bob.gitlab.io", false)]
    [InlineData("https://alice.uk.com", "bob.uk.com", false)]
    [InlineData("https://home.example.com", "ship.example.com", true)]
    [InlineData("https://home.example.co.uk", "ship.example.co.uk", true)]
    [InlineData("https://alice.duckdns.org", "bob.duckdns.org", false)]
    [InlineData("https://co.uk", "ship.co.uk", false)]
    [InlineData("https://home.example.com", "ship.example.com.", false)]
    [InlineData("https://ship.example.com:444", "SHIP.example.com", true)]
    [InlineData("https://ship.example.com:444", "SHIP.example.com.", false)]
    [InlineData("https://ship.example.com.:444", "SHIP.example.com", false)]
    [InlineData("https://ship.example.com.:444", "SHIP.example.com.", false)]
    [InlineData("https://ship.example.com", "http://ship.example.com/", false)]
    [InlineData("http://ship.example.com", "http://ship.example.com/", false)]
    [InlineData("https://192.168.1.10", "192.168.1.10", false)]
    [InlineData("https://192.168.1.10", "192.168.1.11", false)]
    [InlineData("https://192.168.1.10.", "192.168.1.10", false)]
    [InlineData("https://192.168.1.10", "192.168.1.10.", false)]
    [InlineData("https://[::1]", "[0:0:0:0:0:0:0:1]", false)]
    [InlineData("https://[::1]", "192.168.1.10", false)]
    [InlineData("https://ship.example.com", "https://else.example.com/", true)]
    [InlineData("https://ship.example.com", "https://ship.example.com@evil.example/", false)]
    [InlineData("not a uri", "ship.example.com", false)]
    [InlineData("https://ship.example.com", "", false)]
    public void The_pairing_warning_says_same_site_by_the_public_suffix_list(string host, string app, bool known) =>
        Assert.Equal(known, Ship.Core.Dock.DockOrigin.LooksSameSite(host, app, Ship.Tests.Dock.PublicSuffixesTests.InsideTheList));

    [Fact]
    public async Task Pairing_leaves_unknown_sites_unticked_and_explains_the_admin_can_choose()
    {
        await using var portal = await StartAsync();
        using var browser = await DockPortalTests.SignInAsync(portal);

        foreach (var origin in new[] { "https://alice.gitlab.io", "https://alice.uk.com", "https://homepage.example.com" })
        {
            var query = DockPortalTests.PairingQuery(origin: origin, returnUri: origin + "/admin/tabs/dock-return");
            var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct));
            Assert.Contains("SHIP can't confirm this portal is on the same site", page, StringComparison.Ordinal);
            Assert.Contains("It starts off because this portal isn't using https or isn't on SHIP's own site.", page, StringComparison.Ordinal);
            // One approval page: the address first and largest, docking only for another site, the full list under Change.
            Assert.Matches("class=\"ship-connect-address\"><strong class=\"ship-connect-origin\">" + System.Text.RegularExpressions.Regex.Escape(origin), page);
            Assert.Contains("Docking only.", page, StringComparison.Ordinal);
            Assert.Contains("<summary>Change what it may do</summary>", page, StringComparison.Ordinal);
            Assert.DoesNotMatch("id=\"ship-console\" name=\"console\" checked", page);
            Assert.DoesNotMatch("id=\"ship-account\" name=\"account\" checked", page);
        }
    }

    [Fact]
    public async Task Parts_of_SHIP_are_never_promised_to_a_portal_that_names_no_surfaces()
    {
        await using var portal = await StartAsync();
        using var browser = await DockPortalTests.SignInAsync(portal);
        var query = DockPortalTests.PairingQuery(capabilities: "theme surfaces");

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct));

        // The capability box starts ticked, but with no surface the answer keeps none, so the line is hidden whatever is ticked.
        Assert.Matches("id=\"ship-cap-surfaces\"[^>]*checked", page);
        Assert.Matches("<li data-ship-requires=\"ship-cap-surfaces\" data-ship-requires-any=\"\"\\s+hidden", page);
    }

    [Fact]
    public async Task Docking_only_leaves_every_surface_unticked_and_the_summary_lists_each_grant()
    {
        await using var portal = await StartAsync();
        using var browser = await DockPortalTests.SignInAsync(portal);
        var origin = "https://alice.gitlab.io";
        var query = DockPortalTests.PairingQuery(origin: origin, returnUri: origin + "/admin/tabs/dock-return",
            capabilities: "theme search surfaces", surfaces: "account.profile account.security admin.user") + "&permissions=clipboard-write";

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct));

        Assert.Contains("Docking only.", page, StringComparison.Ordinal);
        foreach (var surface in new[] { "account-profile", "account-security", "admin-user" })
        {
            Assert.DoesNotMatch($"id=\"ship-surface-{surface}\"[^>]*checked", page);
            Assert.Matches($"<li data-ship-requires=\"ship-cap-surfaces ship-surface-{surface}[^\"]*\" hidden", page);
        }

        // Requested capabilities start ticked and are listed, navigate isn't (not asked for); the console and account lines
        // start hidden, like their boxes.
        Assert.Matches("<li data-ship-requires=\"ship-cap-theme\">", page);
        Assert.Matches("<li data-ship-requires=\"ship-cap-search\">", page);
        // Every surface starts unticked, so "Show parts of SHIP" does too: the answer would keep none.
        Assert.Matches("<li data-ship-requires=\"ship-cap-surfaces\" data-ship-requires-any=\"ship-cap-surfaces ship-surface-account-profile \\| [^\"]+\"\\s+hidden", page);
        Assert.DoesNotContain("ship-cap-navigate", page, StringComparison.Ordinal);
        Assert.Matches("<li data-ship-requires=\"ship-console\" hidden", page);
        Assert.Matches("<li data-ship-requires=\"ship-account\" hidden", page);
        // Each line names every box it needs, as the answer does: a console editor needs the console, directory search needs search and the console.
        Assert.Contains("data-ship-requires=\"ship-cap-surfaces ship-surface-admin-user ship-console\"", page, StringComparison.Ordinal);
        Assert.Contains("data-ship-requires=\"ship-cap-surfaces ship-surface-account-profile\"", page, StringComparison.Ordinal);
        Assert.Contains("data-ship-requires=\"ship-cap-search ship-cap-directory ship-console\"", page, StringComparison.Ordinal);
        // The portal's permissions ride along in the form, so a trip back to the page keeps them.
        Assert.Contains("name=\"permissions\" value=\"clipboard-write\"", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pairing_saves_the_account_pages_choice_and_existing_pairings_without_it_stay_off()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" }, "Dock": { "Hosts": [ { "Origin": "https://old.example.com", "Capabilities": [ "theme" ] } ] } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var browser = await DockPortalTests.SignInAsync(portal);
        var hosts = portal.Factory.Services.GetRequiredService<DockHosts>();
        await hosts.RefreshNowAsync();
        Assert.False(hosts.Find("https://old.example.com")!.AccountPages);

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(DockPortalTests.PairingQuery(), UriKind.Relative), Ct));
        using var answer = await DockPortalTests.AnswerAsync(browser, DockPortalTests.PairingQuery(), DockRoutes.Allow, "theme", "+account");

        // The test portal answers as localhost, which isn't on the host's site, so the box starts unticked.
        Assert.Contains("id=\"ship-account\" name=\"account\"", page, StringComparison.Ordinal);
        Assert.DoesNotMatch("id=\"ship-account\" name=\"account\" checked", page);
        Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);
        var saved = JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray();
        Assert.True((bool)saved.Single(host => (string?)host!["Origin"] == "https://homepage.example.com")!["AccountPages"]!);
        Assert.False((bool?)saved.Single(host => (string?)host!["Origin"] == "https://old.example.com")!["AccountPages"] ?? false);
        await hosts.RefreshNowAsync();
        Assert.True(hosts.Find("https://homepage.example.com")!.AccountPages);
        Assert.Contains("https://homepage.example.com", portal.Factory.Services.GetRequiredService<FrameAncestors>().AccountOrigins);
    }

    [Fact]
    public void Guarded_buttons_keep_no_filter_opacity_transform_or_blend_inside_a_frame()
    {
        // IntersectionObserver v2 reports a button with any of these as not visible, so the click guard would never let it through.
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        var css = System.Text.RegularExpressions.Regex.Replace(File.ReadAllText(Path.Combine(directory.FullName, "src", "Ship.Portal", "wwwroot", "app.css")), @"/\*.*?\*/", " ", System.Text.RegularExpressions.RegexOptions.Singleline);
        var rules = System.Text.RegularExpressions.Regex.Matches(css, @"(?<selector>[^{}]+)\{(?<body>[^{}]*)\}")
            .Select(match => (Selectors: match.Groups["selector"].Value.Split(',').Select(selector => System.Text.RegularExpressions.Regex.Replace(selector, @"\s+", " ").Trim()).ToList(),
                Body: match.Groups["body"].Value))
            .ToList();
        const string Guarded = "html[data-ship-embed=\"framed\"] [data-guard]";
        var reset = Assert.Single(rules, rule => rule.Selectors.Contains(Guarded + ":hover"));
        foreach (var state in new[] { "", ":hover", ":focus", ":focus-visible", ":active" })
        {
            Assert.Contains(Guarded + state, reset.Selectors);
        }

        Assert.Contains("filter: none !important", reset.Body, StringComparison.Ordinal);
        Assert.Contains("transform: none !important", reset.Body, StringComparison.Ordinal);
        Assert.Contains("mix-blend-mode: normal !important", reset.Body, StringComparison.Ordinal);
        Assert.Contains(rules, rule => rule.Selectors.Contains(Guarded + ":not(:disabled)") && rule.Body.Contains("opacity: 1 !important", StringComparison.Ordinal));
        // Hover feedback in a frame comes from a shade, never one of the effects above.
        Assert.All(rules.Where(rule => rule.Selectors.Any(selector => selector.StartsWith("html[data-ship-embed=\"framed\"]", StringComparison.Ordinal) && selector.Contains("[data-guard]", StringComparison.Ordinal)) && rule != reset),
            rule => Assert.DoesNotMatch(@"(^|[;\s])(filter|transform|mix-blend-mode)\s*:(?!\s*(none|normal)\b)|opacity\s*:(?!\s*1\b)", rule.Body));
    }
    [Fact]
    public async Task The_authenticator_setup_form_carries_the_host_its_page_was_checked_against_into_the_audit()
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(Policy));
        using var scope = portal.Factory.Services.CreateScope();
        var collector = new Microsoft.Extensions.Logging.Testing.FakeLogCollector();
        var auditor = new FramedAuditor(scope.ServiceProvider.GetRequiredService<FrameHost>(), new Microsoft.Extensions.Logging.Testing.FakeLogger<FramedAuditor>(collector));
        Microsoft.AspNetCore.Http.HttpContext Request(string dest, FrameDecision? decision = null)
        {
            var context = new Microsoft.AspNetCore.Http.DefaultHttpContext { RequestServices = scope.ServiceProvider };
            context.Request.Headers["Sec-Fetch-Dest"] = dest;
            if (decision is not null)
            {
                context.Items[typeof(FrameDecision)] = decision;
            }

            return context;
        }

        var field = Ship.Portal.Auth.SecondFactorSignIn.ProtectFrameHost(Request("iframe", new FrameDecision("frame-ancestors " + Account, AccountAllowed: true, HostOrigin: Account, Hinted: true)));
        var unnamed = Ship.Portal.Auth.SecondFactorSignIn.ProtectFrameHost(Request("iframe", new FrameDecision("frame-ancestors " + Account + " " + Console)));
        var topLevel = Ship.Portal.Auth.SecondFactorSignIn.ProtectFrameHost(Request("document", new FrameDecision("frame-ancestors 'none'", HostOrigin: Account)));
        var post = Request("iframe");
        var host = Ship.Portal.Auth.SecondFactorSignIn.FrameHostOf(post, field);
        auditor.Record(post, host, "ann.example", "set up an authenticator app while signing in");
        auditor.Record(post, Ship.Portal.Auth.SecondFactorSignIn.FrameHostOf(post, Account), "cy.example", "set up an authenticator app while signing in");
        auditor.Record(Request("document"), host, "bob.example", "set up an authenticator app while signing in");

        Assert.NotNull(field);
        Assert.DoesNotContain(Account, field, StringComparison.Ordinal);
        Assert.Null(unnamed);
        Assert.Null(topLevel);
        Assert.Equal(Account, host);
        var entries = collector.GetSnapshot().Where(record => record.Id.Id == 8028).Select(record => record.Message).ToList();
        Assert.Equal(2, entries.Count);
        Assert.Contains($"ann.example made a sensitive change inside a home portal's frame: set up an authenticator app while signing in, in {Account}.", entries[0], StringComparison.Ordinal);
        Assert.Contains("cy.example", entries[1], StringComparison.Ordinal);
        Assert.Contains("a home portal not known yet", entries[1], StringComparison.Ordinal);
    }
    [Fact]
    public async Task Unpairing_says_what_it_removed_so_the_audit_follows_the_real_change()
    {
        var file = new InMemoryPolicyFile(Policy);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var scope = portal.Factory.Services.CreateScope();
        var user = await DockPortalTests.SignedInUserAsync(portal, scope);
        var pairing = scope.ServiceProvider.GetRequiredService<DockPairing>();

        var withPages = await pairing.UnpairAsync(user, Account, Ct);
        var again = await pairing.UnpairAsync(user, Account, Ct);
        // Each change to the portals SHIP trusts has a new step-up of its own (Dock 1.6 §12.2).
        var refused = await pairing.UnpairAsync(user, Console, Ct);
        // Tickets keep the sign-in time to the second: a sign-in in the same second would look like the proof already used.
        await Task.Delay(TimeSpan.FromSeconds(1.1), Ct);
        user = await DockPortalTests.SignedInUserAsync(portal, scope);
        var withoutPages = await pairing.UnpairAsync(user, Console, Ct);

        Assert.Equal((true, true, true), (withPages.Saved, withPages.Removed, withPages.RemovedAccountPages));
        Assert.Equal((true, false, false), (again.Saved, again.Removed, again.RemovedAccountPages));
        Assert.False(refused.Saved);
        Assert.Equal((true, true, false), (withoutPages.Saved, withoutPages.Removed, withoutPages.RemovedAccountPages));
    }

    [Fact]
    public void A_change_to_the_account_pages_in_Settings_is_found_per_host()
    {
        static SettingsSection Section(string hosts) => new(
            "Dock", "Docking", null, 77, "v1",
            [new SettingField { Key = "Hosts", Label = "Paired portals", Kind = SettingKind.GroupList, Value = System.Text.Json.JsonElement.Parse(hosts) }], []);

        var before = Section($$"""[ { "Origin": "{{Account}}", "AccountPages": true }, { "Origin": "{{Plain}}" }, { "Origin": "{{Console}}", "AccountPages": true } ]""");
        var after = Section($$"""[ { "Origin": "{{Account}}", "AccountPages": false }, { "Origin": "{{Plain}}", "AccountPages": true }, { "Origin": "{{Both}}", "AccountPages": "yes" } ]""");

        var changes = DockPairing.AccountPagesChanges(before, after);

        Assert.Equal([(Account, false), (Plain, true), (Console, false)], changes);
    }

    [Theory]
    [InlineData("/password", false, false, false, "Password")]
    [InlineData("/password", false, true, false, "Shown")]
    [InlineData("/me", false, false, false, "Shown")]
    [InlineData(UserPath, false, false, false, "ConsoleCheck")]
    [InlineData(UserPath, true, false, false, "Shown")]
    [InlineData("/admin/new/user", true, false, false, "AccountConsoleCheck")]
    [InlineData("/admin/new/user", true, true, true, "Shown")]
    [InlineData("/settings/Mail", true, true, true, "Shown")]
    [InlineData("/settings/Dock", true, true, true, "FullAppCheck")]
    [InlineData("/setup", true, true, true, "FullAppCheck")]
    [InlineData("/connect/dock", true, true, true, "TopLevelOnly")]
    public void A_page_reached_inside_a_frame_shows_only_what_the_frames_CSP_guarantees(
        string path, bool console, bool account, bool both, string expected) =>
        Assert.Equal(expected, MainLayout.FramedViewOf(path, new EmbedStart(true, console, account, both)).ToString());

    [Fact]
    public async Task Someone_elses_password_is_set_in_a_frame_only_after_a_welcome_from_a_host_allowed_both_and_only_while_it_still_is()
    {
        var file = new InMemoryPolicyFile(Policy);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        var hosts = portal.Factory.Services.GetRequiredService<DockHosts>();
        await hosts.RefreshNowAsync();
        using var scope = portal.Factory.Services.CreateScope();
        var host = scope.ServiceProvider.GetRequiredService<FrameHost>();
        // Even a page whose CSP only lets in hosts allowed both waits for the welcome (Dock 1.1 §12.2).
        var framed = new EmbedStart(true, ConsoleAllowed: true, AccountAllowed: true, AccountConsoleAllowed: true);

        Assert.True(OwnWindowDialog.SetsPasswordsHere(null, null));
        Assert.True(OwnWindowDialog.SetsPasswordsHere(new EmbedStart(false), null));
        Assert.False(OwnWindowDialog.SetsPasswordsHere(framed, host));
        Assert.False(host.Welcomed("https://stranger.example.com"));
        Assert.False(OwnWindowDialog.SetsPasswordsHere(framed, host));
        Assert.True(host.Welcomed(Both));
        Assert.True(OwnWindowDialog.SetsPasswordsHere(framed, host));
        Assert.False(host.Welcomed(Account), "one welcome per page");
        Assert.Equal(Both, host.Origin);

        // The host loses the option: pages already open in it stop setting passwords too.
        file.Edit(Policy.Replace("\"AllowConsole\": true, \"AccountPages\": true", "\"AllowConsole\": true", StringComparison.Ordinal));
        await WaitForAsync(async () =>
        {
            await hosts.RefreshNowAsync();
            return !OwnWindowDialog.SetsPasswordsHere(framed, host);
        });

        // A welcome from another host than the one the page's CSP named isn't taken.
        using var other = portal.Factory.Services.CreateScope();
        var checkedHost = other.ServiceProvider.GetRequiredService<FrameHost>();
        checkedHost.Start(new EmbedStart(true, HostOrigin: Console));
        Assert.False(checkedHost.Welcomed(Account));
        Assert.True(checkedHost.Welcomed(Console));
        Assert.False(OwnWindowDialog.SetsPasswordsHere(framed, checkedHost));
    }

    [Fact]
    public async Task Delete_rename_restore_and_bulk_changes_open_in_SHIPs_own_window_for_a_host_allowed_both_but_not_everything()
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(Policy));
        await portal.Factory.Services.GetRequiredService<DockHosts>().RefreshNowAsync();
        await using var scope = portal.Factory.Services.CreateAsyncScope();
        ((Microsoft.AspNetCore.Components.Routing.IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.Components.NavigationManager>())
            .Initialize("http://localhost/", "http://localhost/admin/users");
        var host = scope.ServiceProvider.GetRequiredService<FrameHost>();
        Assert.True(host.Welcomed(Both));
        var framed = new EmbedStart(true, ConsoleAllowed: true, AccountAllowed: true, AccountConsoleAllowed: true);
        await using var renderer = new Microsoft.AspNetCore.Components.Web.HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<Microsoft.Extensions.Logging.ILoggerFactory>());

        async Task<(Task<bool> Refused, string Html)> AskAsync(EmbedStart? embed, bool passwordForOthers) => await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var parameters = Microsoft.AspNetCore.Components.ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                [nameof(RefusingHost.Embed)] = embed,
                [nameof(RefusingHost.Host)] = host,
                [nameof(RefusingHost.PasswordForOthers)] = passwordForOthers,
            });
            var rendered = await renderer.RenderComponentAsync<RefusingHost>(parameters);
            return (RefusingHost.Last!, System.Net.WebUtility.HtmlDecode(rendered.ToHtmlString()));
        });

        var (ownWindow, html) = await AskAsync(framed, passwordForOthers: false);
        var (password, _) = await AskAsync(framed, passwordForOthers: true);
        var (topLevel, _) = await AskAsync(new EmbedStart(false), passwordForOthers: false);

        Assert.Contains("this only works in SHIP's own window", html, StringComparison.Ordinal);
        Assert.False(ownWindow.IsCompleted, "the action waits for the dialog and then stops");
        Assert.False(await password, "another person's password stays in the frame of a host allowed both");
        Assert.False(await topLevel);
    }

    [Theory]
    // No host here has everything: these would be blank for all of them, a deep link or a reload alike.
    [InlineData("/settings", null)]
    [InlineData("/settings/general", Both)]
    [InlineData("/setup/wizard", Both)]
    // The host showing it isn't allowed the page, though another is.
    [InlineData("/admin/users", Account)]
    [InlineData("/settings/Mail", Console)]
    public async Task An_admin_page_the_frame_may_not_show_offers_SHIPs_own_window_instead_of_a_blank_frame(string path, string? host)
    {
        await using var portal = await StartAsync();
        using var client = portal.CreateBrowser();

        using var direct = await HostLoadAsync(client, path, host);

        Assert.Equal(HttpStatusCode.Redirect, direct.StatusCode);
        var offer = direct.Headers.Location!.OriginalString;
        Assert.Equal($"/in-own-window?page={Uri.EscapeDataString(path)}", offer);
        using var page = await HostLoadAsync(client, offer, host);
        var html = await page.Content.ReadAsStringAsync(Ct);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains(Account, AncestorsOf(Assert.Single(page.Headers.GetValues("Content-Security-Policy"))), StringComparison.Ordinal);
        Assert.Contains("This page opens in its own window", html, StringComparison.Ordinal);
        Assert.Contains($"href=\"{new Uri(client.BaseAddress!, path)}\" target=\"_blank\" rel=\"noopener noreferrer\"", html, StringComparison.Ordinal);
        Assert.Equal("no-referrer", Assert.Single(page.Headers.GetValues("Referrer-Policy")));
        // Nothing for frame.js to load by itself: where the browser doesn't name the host (no location.ancestorOrigins), it
        // would go straight back to the refused page and leave the frame blank.
        Assert.DoesNotContain("data-ship-frame-check", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/admin/users", Console)]
    [InlineData("/settings/Mail", Both)]
    [InlineData("/me", Plain)]
    // A load that doesn't say who it's from, where some host is allowed the page: the browser decides, as before.
    [InlineData("/admin/users", null)]
    public async Task A_page_the_frame_may_show_is_served_as_before(string path, string? host)
    {
        await using var portal = await StartAsync();
        using var client = portal.CreateBrowser();

        using var direct = await HostLoadAsync(client, path, host);

        Assert.DoesNotContain("/in-own-window", direct.Headers.Location?.OriginalString ?? string.Empty, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/admin/users", "/admin/users")]
    [InlineData("/settings/Mail?tab=smtp", "/settings/Mail?tab=smtp")]
    [InlineData("/admin/users/00000000-0000-0000-0000-000000000002?code=abc&tab=account&state=x#token", "/admin/users/00000000-0000-0000-0000-000000000002?tab=account")]
    [InlineData("/setup/wizard?nonce=1&tab=a%2F..", "/setup/wizard")]
    [InlineData("/settings/%2e%2e/set-password", null)]
    [InlineData("/settings/%2E%2e/set-password", null)]
    [InlineData("/settings/%252e%252e/set-password", null)]
    [InlineData("/settings/../set-password", null)]
    [InlineData("/admin/./users", null)]
    [InlineData("/settings%2Fgeneral", null)]
    [InlineData("/admin/%5C..%5Cme", null)]
    [InlineData("/admin\\users", null)]
    [InlineData("/admin//users", null)]
    [InlineData("//evil.example/admin", null)]
    [InlineData("https://evil.example/admin", null)]
    [InlineData("/admin/%0d%0a", null)]
    [InlineData("/me", null)]
    [InlineData("/settingsx", null)]
    public void The_offer_links_only_to_a_plain_admin_address(string asked, string? offered) =>
        Assert.Equal(offered, Ship.Portal.Embedding.FramePaths.AdminOffer(asked));

    // Both kinds of page the launcher opens go through one check, so each bad address is tried as each kind. "{0}" is a page
    // of that kind.
    [Theory]
    [InlineData("//evil.example{0}")]
    [InlineData("//{0}")]
    [InlineData("/\\evil.example{0}")]
    [InlineData("\\evil.example{0}")]
    [InlineData("{0}\\..\\me")]
    [InlineData("{0}?returnUrl=\\evil.example")]
    [InlineData("{0}//evil.example")]
    [InlineData("{0}%2F..%2Fme")]
    [InlineData("{0}%2fx")]
    [InlineData("{0}%252Fx")]
    [InlineData("{0}%5Cx")]
    [InlineData("{0}%255cx")]
    [InlineData("%2F%2Fevil.example{0}")]
    [InlineData("{0}/.")]
    [InlineData("{0}/..")]
    [InlineData("{0}/../me")]
    [InlineData("{0}/%2e/x")]
    [InlineData("{0}/%2E%2E/me")]
    [InlineData("{0}/.%2e/me")]
    [InlineData("{0}/%252e%252e/me")]
    [InlineData("/..{0}")]
    [InlineData("https://evil.example{0}")]
    [InlineData("https:{0}")]
    [InlineData("javascript:alert(1)//{0}")]
    [InlineData("{0}:x")]
    [InlineData("evil.example{0}")]
    [InlineData("{0}\t")]
    [InlineData("{0}\r\nx")]
    [InlineData("/\t{0}")]
    [InlineData("{0}?x=\n")]
    [InlineData("{0}%00")]
    [InlineData("{0}/%0d%0a")]
    [InlineData("{0}%20x")]
    [InlineData("{0}%25")]
    [InlineData("")]
    public void A_bad_address_opens_neither_a_password_page_nor_an_admin_page(string bad)
    {
        Assert.Null(Ship.Portal.Embedding.FramePaths.PasswordOffer(string.Format(CultureInfo.InvariantCulture, bad, "/password")));
        Assert.Null(Ship.Portal.Embedding.FramePaths.AdminOffer(string.Format(CultureInfo.InvariantCulture, bad, "/settings")));
    }

    [Theory]
    [InlineData("/password", "/password")]
    [InlineData("/signin?returnUrl=%2Fme%3Ftab%3D1", "/signin?returnUrl=%2Fme%3Ftab%3D1")]
    [InlineData("/signin?error=admin_reauth_required", "/signin?error=admin_reauth_required")]
    [InlineData("/set-password#t=abc", "/set-password#t=abc")]
    [InlineData("/sign%69n", "/signin")]
    [InlineData("/me", null)]
    [InlineData("/passwords", null)]
    public void A_password_page_keeps_its_query(string asked, string? offered) =>
        Assert.Equal(offered, Ship.Portal.Embedding.FramePaths.PasswordOffer(asked));

    [Fact]
    public async Task An_offer_asked_for_by_a_crafted_address_goes_home_and_HEAD_is_redirected_like_GET()
    {
        await using var portal = await StartAsync();
        using var client = portal.CreateBrowser();

        using var crafted = await HostLoadAsync(client, $"/in-own-window?page={Uri.EscapeDataString("/settings/%2e%2e/set-password")}", Plain);
        using var request = new HttpRequestMessage(HttpMethod.Head, new Uri("/settings", UriKind.Relative));
        request.Headers.Add("Sec-Fetch-Dest", "iframe");
        using var head = await client.SendAsync(request, Ct);

        Assert.Equal("/", new Uri(client.BaseAddress!, crafted.Headers.Location!).AbsolutePath);
        Assert.Equal("/in-own-window?page=%2Fsettings", head.Headers.Location?.OriginalString);
    }

    // A portal's own load of its frame: cross-site, naming itself in the Referer (or not at all).
    private static async Task<HttpResponseMessage> HostLoadAsync(HttpClient client, string path, string? host)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
        request.Headers.Add("Sec-Fetch-Dest", "iframe");
        request.Headers.Add("Sec-Fetch-Site", "same-site");
        if (host is not null)
        {
            request.Headers.Referrer = new Uri(host + "/");
        }

        return await client.SendAsync(request, Ct);
    }

    /// <summary>Asks OwnWindowDialog.RefuseInFrameAsync, as the admin pages do before deleting, renaming, restoring or a bulk change.</summary>
    private sealed class RefusingHost : Microsoft.AspNetCore.Components.ComponentBase
    {
        public static Task<bool>? Last { get; private set; }

        [Microsoft.AspNetCore.Components.Inject]
        private MudBlazor.IDialogService Dialogs { get; set; } = default!;

        [Microsoft.AspNetCore.Components.Inject]
        private Microsoft.AspNetCore.Components.NavigationManager Navigation { get; set; } = default!;

        [Microsoft.AspNetCore.Components.Parameter]
        public EmbedStart? Embed { get; set; }

        [Microsoft.AspNetCore.Components.Parameter]
        public FrameHost? Host { get; set; }

        [Microsoft.AspNetCore.Components.Parameter]
        public bool PasswordForOthers { get; set; }

        protected override async Task OnInitializedAsync()
        {
            // Once the provider below has rendered and listens for dialogs.
            await Task.Yield();
            Last = OwnWindowDialog.RefuseInFrameAsync(Embed, Dialogs, Navigation, Host, PasswordForOthers);
        }

        protected override void BuildRenderTree(Microsoft.AspNetCore.Components.Rendering.RenderTreeBuilder builder)
        {
            builder.OpenComponent<MudBlazor.MudDialogProvider>(0);
            builder.CloseComponent();
        }
    }
    [Fact]
    public async Task Pages_already_open_lose_what_a_host_was_allowed_once_the_pairing_changes()
    {
        var file = new InMemoryPolicyFile(Policy);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        var hosts = portal.Factory.Services.GetRequiredService<DockHosts>();
        await hosts.RefreshNowAsync();
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();
        var hinted = new EmbedStart(true, true, true, true, Both);

        Assert.Equal("Shown", MainLayout.FramedViewOf("/admin/new/user", MainLayout.Still(hinted, ancestors, null)).ToString());

        file.Edit(Policy.Replace("\"AllowConsole\": true, \"AccountPages\": true", "\"AllowConsole\": true", StringComparison.Ordinal));
        await WaitForAsync(async () =>
        {
            await hosts.RefreshNowAsync();
            return MainLayout.FramedViewOf("/admin/new/user", MainLayout.Still(hinted, ancestors, null)).ToString() == "AccountConsoleCheck";
        });
        Assert.Equal("Password", MainLayout.FramedViewOf("/password", MainLayout.Still(hinted, ancestors, null)).ToString());
        Assert.Equal("Shown", MainLayout.FramedViewOf(UserPath, MainLayout.Still(hinted, ancestors, null)).ToString());

        // A page several hosts could show: the account pages wait until it's known which host it is; the console doesn't.
        var shared = new EmbedStart(true, true, true, false);
        Assert.Equal("Password", MainLayout.FramedViewOf("/password", MainLayout.Still(shared, ancestors, null)).ToString());
        Assert.Equal("Shown", MainLayout.FramedViewOf("/password", MainLayout.Still(shared, ancestors, Account)).ToString());
        Assert.Equal("Shown", MainLayout.FramedViewOf(UserPath, MainLayout.Still(shared, ancestors, null)).ToString());
    }

    [Fact]
    public async Task A_framed_page_carries_the_sessions_objectGUID_and_a_ready_switch_account_only_when_the_ticket_has_one()
    {
        await using var portal = await StartAsync();
        using var older = await DockPortalTests.SignInAsync(portal);
        portal.Directory.Replace(Ship.Tests.Broker.FakeDirectory.Jordan with { ObjectGuid = Guid.Parse("6F1C2A3B-4D5E-4F60-8A9B-0C1D2E3F4A5B") });
        using var browser = await DockPortalTests.SignInAsync(portal);

        using var framed = await FramedAsync(browser, "/me");
        using var olderFramed = await FramedAsync(older, "/me");
        var page = WebUtility.HtmlDecode(await framed.Content.ReadAsStringAsync(Ct));
        var olderPage = WebUtility.HtmlDecode(await olderFramed.Content.ReadAsStringAsync(Ct));

        Assert.Contains("data-ship-person=\"6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b\"", page, StringComparison.Ordinal);
        // Hidden until dock-ship.js finds the host's person is someone else.
        Assert.Matches("<section class=\"ship-other-person\"[\\s\\S]*You're signed in to SHIP as Jordan Langley[\\s\\S]*action=\"/auth/signout\"[\\s\\S]*Switch account", page);
        Assert.DoesNotContain("data-ship-person", olderPage, StringComparison.Ordinal);
        Assert.DoesNotContain("ship-other-person", olderPage, StringComparison.Ordinal);
    }

    private static async Task WaitForAsync(Func<Task<bool>> done)
    {
        for (var i = 0; i < 100; i++)
        {
            if (await done())
            {
                return;
            }

            await Task.Delay(50, Ct);
        }

        Assert.Fail("It didn't happen within five seconds.");
    }
}
