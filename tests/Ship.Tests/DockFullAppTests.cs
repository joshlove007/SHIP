using System.Net;
using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Rendering;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using MudBlazor;
using Ship.Broker.Core;
using Ship.Broker.Core.SecureAccount;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Components.Admin;
using Ship.Portal.Components.Common;
using Ship.Portal.Components.Layout;
using Ship.Portal.Components.Pages;
using Ship.Portal.Embedding;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>
/// "Everything works inside": a paired host with both grants and <c>FullApp</c> frames every page and does every action; any
/// other host keeps the own-window behaviour. It's opt-in, apart from the one-time upgrade of pairings an admin made before.
/// </summary>
public class DockFullAppTests
{
    private const string Full = "https://full.example.com";
    private const string Both = "https://both.example.com";
    private const string Console = "https://console.example.com";
    private const string Account = "https://account.example.com";
    private const string Configured = "https://organizr.example.com";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    private const string Surfaces = "\"Surfaces\": [ \"account.profile\", \"account.security\", \"admin.user\", \"admin.group\" ]";

    private const string Policy = $$"""
        { "Admin": { "Group": "SHIP Admins" },
          "Dock": { "Hosts": [
            { "Origin": "{{Full}}", "Capabilities": [ "theme", "surfaces" ], {{Surfaces}}, "AllowConsole": true, "AccountPages": true, "FullApp": true },
            { "Origin": "{{Both}}", "Capabilities": [ "theme" ], "AllowConsole": true, "AccountPages": true },
            { "Origin": "{{Console}}", "Capabilities": [ "theme" ], "AllowConsole": true, "FullApp": true },
            { "Origin": "{{Account}}", "Capabilities": [ "theme" ], "AccountPages": true, "FullApp": true } ] } }
        """;

    private static async Task<PortalWithBroker> StartAsync(string policy = Policy, params (string Key, string Value)[] settings)
    {
        var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(policy), factory: new PortalFactory(settings));
        await portal.Factory.Services.GetRequiredService<DockHosts>().RefreshNowAsync();
        return portal;
    }

    private static string AncestorsOf(string csp) => csp[(csp.IndexOf("frame-ancestors", StringComparison.Ordinal) + 16)..];

    /// <summary>Every routable page of the portal, with its parameters filled in (every Settings section and setup step).</summary>
    private static List<string> EveryPage()
    {
        var sections = FramePaths.TrustSettings.Concat(FramePaths.FramableSettings).Append("SomethingNew").ToList();
        var templates = typeof(MainLayout).Assembly.GetTypes()
            .SelectMany(type => type.GetCustomAttributes(typeof(RouteAttribute), false).Cast<RouteAttribute>())
            .Select(route => route.Template)
            .ToList();
        Assert.True(templates.Count > 50, string.Join(", ", templates));
        return
        [
            .. templates.SelectMany(template => template.Contains("{Section}", StringComparison.Ordinal)
                    ? sections.Select(section => template.Replace("{Section}", section, StringComparison.Ordinal))
                    : [template])
                .Select(path => Regex.Replace(path, @"\{(\w+)(:[^}]*)?\}", match => match.Groups[1].Value switch
                {
                    "Step" => "admin-group",
                    "Kind" => "user",
                    _ => "6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11",
                })),
        ];
    }

    [Fact]
    public async Task Every_page_is_framed_by_a_host_where_everything_works_and_only_pairing_is_not()
    {
        await using var portal = await StartAsync(settings: ("Ship:Hosting:FrameAncestors:0", Configured));
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();
        var pages = EveryPage();
        var loaded = ancestors.Decide("/me", Full);
        var clientSide = new EmbedStart(true, loaded.ConsoleAllowed, loaded.AccountAllowed, loaded.AccountConsoleAllowed, loaded.HostOrigin, loaded.FullAppAllowed);

        Assert.Equal([DockRoutes.PairingPath], pages.Where(path => FramePaths.ClassOf(path) == FrameClass.Never));
        foreach (var path in pages.Where(path => path != DockRoutes.PairingPath))
        {
            var decision = ancestors.Decide(path, Full);
            var frameAncestors = AncestorsOf(decision.ContentSecurityPolicy);

            Assert.True(frameAncestors.Split(' ').Contains(Full), $"{path}: {frameAncestors}");
            // A page loaded elsewhere and reached inside the live page shows too, not the "own window" note.
            Assert.True(MainLayout.FramedViewOf(path.Split('?')[0], MainLayout.Still(clientSide, ancestors, null)) == MainLayout.FramedPage.Shown, path);
        }
    }

    [Fact]
    public async Task Pages_only_where_everything_works_are_never_framed_by_any_other_host()
    {
        await using var portal = await StartAsync(settings: ("Ship:Hosting:FrameAncestors:0", Configured));
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();
        var pages = EveryPage().Where(path => FramePaths.ClassOf(path) == FrameClass.FullApp).ToList();

        Assert.Equal([Full], ancestors.FullAppOrigins);
        Assert.Contains("/settings/Dock", pages);
        Assert.Contains("/admin/import", pages);
        Assert.Contains("/admin/computers/bitlocker", pages);
        foreach (var path in pages)
        {
            foreach (var hint in new[] { Both, Console, Account, Configured, null })
            {
                var decision = ancestors.Decide(path, hint);
                Assert.Equal($"'self' {Full}", AncestorsOf(decision.ContentSecurityPolicy));
            }

            Assert.Equal("'self'", AncestorsOf(ancestors.Decide(path, Full, nested: false).ContentSecurityPolicy));
            Assert.Equal(MainLayout.FramedPage.FullAppCheck,
                MainLayout.FramedViewOf(path, new EmbedStart(true, true, true, true, Both)));
        }
    }

    [Fact]
    public async Task With_FrameScope_SelfService_no_host_does_everything()
    {
        await using var portal = await StartAsync(settings: ("Ship:Hosting:FrameScope", "SelfService"));
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();

        Assert.Empty(ancestors.FullAppOrigins);
        Assert.Equal("'self'", AncestorsOf(ancestors.ContentSecurityPolicyFor("/settings/Dock")));
    }

    [Theory]
    [InlineData("/settings", false)]
    [InlineData("/settings/Dock", false)]
    [InlineData("/admin/import", false)]
    [InlineData("/admin/computers/bitlocker", false)]
    [InlineData("/admin/objects/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11/delegate", false)]
    [InlineData("/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11/copy", false)]
    [InlineData("/admin/new/user", false)]
    [InlineData("/admin/family", false)]
    [InlineData("/setup/wizard", false)]
    [InlineData("/password", false)]
    [InlineData("/signin", false)]
    [InlineData("/register", false)]
    [InlineData("/forgot", false)]
    [InlineData("/set-password", false)]
    [InlineData("/secure-account?t=abc", false)]
    [InlineData("/connect/dock", true)]
    [InlineData("/auth/signout", true)]
    [InlineData("/auth/entra/start", true)]
    [InlineData("/oidc/authorize", true)]
    [InlineData("/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11?do=reset", true)]
    public void A_host_where_everything_works_may_navigate_to_every_page_but_pairing_third_party_sign_in_sign_out_and_actions(string path, bool refused) =>
        Assert.Equal(refused, FramePaths.RefusesHostNavigation(path, accountPages: true, fullApp: true));

    [Theory]
    // What only shows where everything works waits for that host's own welcome (Dock 1.3 §12.2), not just the CSP.
    [InlineData("/settings/Dock", null, false, "AwaitingWelcome")]
    [InlineData("/settings/Dock", Both, false, "FullAppCheck")]
    [InlineData("/settings/Dock", Full, true, "Shown")]
    [InlineData("/setup/wizard", null, false, "AwaitingWelcome")]
    [InlineData("/secure-account", null, false, "Shown")]
    [InlineData("/me", null, false, "Shown")]
    [InlineData("/settings/Mail", null, false, "Shown")]
    public void Full_app_pages_wait_for_the_welcome(string path, string? welcomed, bool fullApp, string expected) =>
        Assert.Equal(expected, MainLayout.AfterWelcome(MainLayout.FramedPage.Shown, path, welcomed, fullApp).ToString());

    [Fact]
    public void Settings_is_a_section_and_search_reaches_it_only_where_everything_works()
    {
        var sections = FramedSections.Build(true, true, false, false, true, settingsHere: true);
        var items = new List<PaletteItem> { new(PaletteCatalog.PagesGroup, "Docking", "Settings", "", "/settings/Dock") };

        Assert.Equal("/settings", Assert.Single(sections, section => section.Id == "settings").Path);
        Assert.DoesNotContain(FramedSections.Build(true, true, false, false, true), section => section.Id == "settings");
        Assert.Single(FramedSearchResult.From(items, 10, accountPages: true, fullApp: true));
        Assert.Empty(FramedSearchResult.From(items, 10, accountPages: true));
    }

    [Fact]
    public async Task Refused_actions_work_after_a_welcome_from_a_host_where_everything_works_and_dangerous_ones_ask_first()
    {
        var file = new InMemoryPolicyFile(Policy);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        var hosts = portal.Factory.Services.GetRequiredService<DockHosts>();
        await hosts.RefreshNowAsync();
        using var browser = await DockPortalTests.SignInAsync(portal);
        await using var scope = portal.Factory.Services.CreateAsyncScope();
        ((Microsoft.AspNetCore.Components.Routing.IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>())
            .Initialize("http://localhost/", "http://localhost/admin/users");
        var user = await DockPortalTests.SignedInUserAsync(portal, scope);
        ((IHostEnvironmentAuthenticationStateProvider)scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>())
            .SetAuthenticationState(Task.FromResult(new AuthenticationState(user)));
        var host = scope.ServiceProvider.GetRequiredService<FrameHost>();
        var stepUp = scope.ServiceProvider.GetRequiredService<FramedStepUp>();
        var framed = new EmbedStart(true, true, true, true, null, true);
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());

        async Task<(Task<bool> Asked, string Html)> AskAsync(Func<IDialogService, Task<bool>> ask) => await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var rendered = await renderer.RenderComponentAsync<Asking>(ParameterView.FromDictionary(new Dictionary<string, object?> { [nameof(Asking.Ask)] = ask }));
            return (Asking.Last!, WebUtility.HtmlDecode(rendered.ToHtmlString()));
        });

        Assert.True(host.Welcomed(Full));
        Assert.False(await OwnWindowDialog.RefuseInFrameAsync(framed, new DialogService(), null!, host));
        Assert.True(await stepUp.ConfirmDangerousAsync(user, new EmbedStart(false), new DialogService()));
        // Without an authenticator app the password is asked for: a dangerous change never goes ahead unasked in a frame.
        var (password, asked) = await AskAsync(dialogs => stepUp.ConfirmDangerousAsync(user, framed, dialogs));
        Assert.False(password.IsCompleted);
        Assert.Contains("enter your current password", asked, StringComparison.Ordinal);

        // The host loses it while the page is open: the change doesn't go ahead.
        file.Edit(Policy.Replace("\"AccountPages\": true, \"FullApp\": true }", "\"AccountPages\": true }", StringComparison.Ordinal));
        for (var i = 0; i < 100 && host.FullApp; i++)
        {
            await Task.Delay(50, Ct);
            await hosts.RefreshNowAsync();
        }

        var (refused, html) = await AskAsync(dialogs => stepUp.ConfirmDangerousAsync(user, framed, dialogs));
        Assert.False(refused.IsCompleted);
        Assert.Contains("This portal can't do this any more", html, StringComparison.Ordinal);
    }

    /// <summary>Asks something that shows a dialog, with a provider to show it in.</summary>
    private sealed class Asking : ComponentBase
    {
        public static Task<bool>? Last { get; private set; }

        [Inject]
        private IDialogService Dialogs { get; set; } = default!;

        [Parameter]
        public Func<IDialogService, Task<bool>> Ask { get; set; } = default!;

        protected override async Task OnInitializedAsync()
        {
            await Task.Yield();
            Last = Ask(Dialogs);
            // Long enough for the dialog to be asked for (after a broker call); it then waits for an answer.
            try
            {
                await Last.WaitAsync(TimeSpan.FromSeconds(1), Ct);
            }
            catch (TimeoutException)
            {
            }
        }

        protected override void BuildRenderTree(RenderTreeBuilder builder)
        {
            builder.OpenComponent<MudDialogProvider>(0);
            builder.CloseComponent();
        }
    }

    [Fact]
    public void Pairings_an_admin_made_with_both_grants_are_turned_on_once_and_recorded_and_everything_else_stays_off()
    {
        var file = new InMemoryPolicyFile("""
            { "Admin": { "Group": "SHIP Admins" },
              "Dock": { "Hosts": [
                { "Origin": "https://both.example.com", "AllowConsole": true, "AccountPages": true, "PairedBy": "jane.admin" },
                { "Origin": "https://console.example.com", "AllowConsole": true, "PairedBy": "jane.admin" },
                { "Origin": "https://hand.example.com", "AllowConsole": true, "AccountPages": true },
                { "Origin": "https://off.example.com", "AllowConsole": true, "AccountPages": true, "PairedBy": "jane.admin", "FullApp": false } ] } }
            """);
        var logs = new FakeLogCollector();

        _ = TestBroker.Create(new FakeDirectory(), TestBroker.Clock(), logs: logs, policyFile: file);
        var written = file.Read()!;
        _ = TestBroker.Create(new FakeDirectory(), TestBroker.Clock(), logs: logs, policyFile: file);

        var hosts = JsonNode.Parse(written)!["Dock"]!["Hosts"]!.AsArray();
        Assert.Equal([true, false, null, false], hosts.Select(host => (bool?)host!["FullApp"]));
        // Where everything works, SHIP picks a security phrase on its own.
        Assert.Equal([3, 0, 0, 0], hosts.Select(host => ((string?)host!["SecurityPhrase"])?.Split(' ').Length ?? 0));
        Assert.Equal(written, file.Read());
        var record = Assert.Single(logs.GetSnapshot(), entry => entry.Id.Id == 8010);
        Assert.Contains("https://both.example.com", record.Message, StringComparison.Ordinal);
        Assert.Contains("Turn it off in Settings, Docking", record.Message, StringComparison.Ordinal);
    }

    // SHIP at https://ship.example.com on a clock inside the suffix list's life, signed in as an admin, so the approval page can
    // tell home.example.com is on its own site.
    private static async Task<(PortalWithBroker Portal, HttpClient Browser)> OnItsOwnSiteAsync(string policy)
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(
            new DateTimeOffset(Ship.Core.Dock.PublicSuffixes.List.Date.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero).AddDays(30));
        var portal = await PortalWithBroker.StartAsync(portalTime: time, policyFile: new InMemoryPolicyFile(policy));
        await portal.Factory.Services.GetRequiredService<DockHosts>().RefreshNowAsync();
        var browser = portal.Factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true,
            BaseAddress = new Uri("https://ship.example.com"),
        });
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return (portal, browser);
    }

    private static async Task<string> ApprovalPageAsync(HttpClient browser, string origin) =>
        WebUtility.HtmlDecode(await browser.GetStringAsync(
            new Uri(DockPortalTests.PairingQuery(origin: origin, returnUri: origin + "/admin/tabs/dock-return", capabilities: "theme"), UriKind.Relative), Ct));

    [Fact]
    public async Task A_paired_portal_on_another_site_is_told_what_it_has_not_docking_only()
    {
        await using var portal = await StartAsync();
        using var browser = await DockPortalTests.SignInAsync(portal);

        var page = await ApprovalPageAsync(browser, Both);

        Assert.DoesNotContain("Docking only.", page, StringComparison.Ordinal);
        Assert.Contains("This portal already has the admin console or the sign-in and password pages", page, StringComparison.Ordinal);
        Assert.Matches("id=\"ship-console\" name=\"console\" checked", page);
        Assert.Matches("<li data-ship-requires=\"ship-console\">", page);
    }

    [Theory]
    [InlineData("https://home.example.com", true)]
    [InlineData("https://alice.gitlab.io", false)]
    public async Task A_first_pairing_starts_with_everything_inside_ticked_only_from_SHIPs_own_site(string origin, bool ticked)
    {
        var (portal, browser) = await OnItsOwnSiteAsync("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var _ = portal;
        using var __ = browser;

        var page = await ApprovalPageAsync(browser, origin);

        Assert.Contains("Everything works inside", page, StringComparison.Ordinal);
        Assert.Equal(ticked, System.Text.RegularExpressions.Regex.IsMatch(page, "id=\"ship-full\" name=\"full\" checked"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_paired_portal_on_SHIPs_own_site_starts_from_its_stored_everything_inside(bool fullApp)
    {
        var policy = $$"""
            { "Admin": { "Group": "SHIP Admins" },
              "Dock": { "Hosts": [ { "Origin": "https://home.example.com", "Capabilities": [ "theme" ], "AllowConsole": true, "AccountPages": true, "FullApp": {{(fullApp ? "true" : "false")}} } ] } }
            """;
        var (portal, browser) = await OnItsOwnSiteAsync(policy);
        await using var _ = portal;
        using var __ = browser;

        var page = await ApprovalPageAsync(browser, "https://home.example.com");

        Assert.Matches("id=\"ship-account\" name=\"account\" checked", page);
        Assert.Equal(fullApp, System.Text.RegularExpressions.Regex.IsMatch(page, "id=\"ship-full\" name=\"full\" checked"));
    }

    [Theory]
    // Ticked on the approval page: saved only with both grants.
    [InlineData(new[] { "theme", "+console", "+account", "+full" }, true)]
    [InlineData(new[] { "theme", "+console", "+account" }, false)]
    [InlineData(new[] { "theme", "+console", "+full" }, false)]
    public async Task A_new_pairing_does_everything_only_when_the_admin_ticks_it_with_both_grants(string[] ticked, bool full)
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var browser = await DockPortalTests.SignInAsync(portal);
        var query = DockPortalTests.PairingQuery(capabilities: "theme");

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct));
        using var answer = await DockPortalTests.AnswerAsync(browser, query, DockRoutes.Allow, ticked);
        var again = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(query, UriKind.Relative), Ct));

        Assert.Contains("Everything works inside", page, StringComparison.Ordinal);
        Assert.DoesNotMatch("id=\"ship-full\" name=\"full\" checked", page);
        Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);
        Assert.EndsWith(full ? "&fullApp=1" : "&fullApp=0", answer.Headers.Location?.OriginalString, StringComparison.Ordinal);
        var host = Assert.Single(JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray())!;
        Assert.Equal(full, (bool)host["FullApp"]!);
        var phrase = (string?)host["SecurityPhrase"];
        Assert.Equal(full, phrase is not null);
        // Re-approval starts from what it has now, and keeps the security phrase and whether it shows.
        Assert.Equal(full, again.Contains("id=\"ship-full\" name=\"full\" checked", StringComparison.Ordinal));
        var edited = JsonNode.Parse(file.Read()!)!;
        edited["Dock"]!["Hosts"]![0]!["ShowSecurityPhrase"] = false;
        file.Edit(edited.ToJsonString());
        using var reapproved = await DockPortalTests.AnswerAsync(browser, query, DockRoutes.Allow, ticked);
        var kept = Assert.Single(JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]!.AsArray())!;
        Assert.Equal(phrase, (string?)kept["SecurityPhrase"]);
        Assert.False((bool)kept["ShowSecurityPhrase"]!);
    }

    [Fact]
    public async Task The_security_phrase_shows_only_after_the_welcome_to_admins_and_never_reaches_the_portal()
    {
        const string phrase = "otter lamp brick";
        var policy = Policy.Replace("\"FullApp\": true },", $"\"FullApp\": true, \"SecurityPhrase\": \"{phrase}\" }},", StringComparison.Ordinal);
        var file = new InMemoryPolicyFile(policy);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        await portal.Factory.Services.GetRequiredService<DockHosts>().RefreshNowAsync();
        using var browser = await DockPortalTests.SignInAsync(portal);
        foreach (var path in new[] { "/me", "/settings/Dock", "/admin/users" })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
            request.Headers.Add("Sec-Fetch-Dest", "iframe");
            request.Headers.Add("Sec-Fetch-Site", "same-origin");
            request.Headers.Add("Cookie", $"{FrameAncestors.HostHintCookie}={Uri.EscapeDataString(Full)}");
            using var response = await browser.SendAsync(request, Ct);
            var html = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(Ct));

            // What the hello to the portal is built from says it does everything, and never the phrase.
            Assert.Contains($"{{\"origin\":\"{Full}\",\"capabilities\":[\"theme\",\"surfaces\"],\"fullApp\":true}}", html, StringComparison.Ordinal);
            Assert.DoesNotContain(phrase, html, StringComparison.Ordinal);
        }

        await using var scope = portal.Factory.Services.CreateAsyncScope();
        ((Microsoft.AspNetCore.Components.Routing.IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>())
            .Initialize("http://localhost/", "http://localhost/settings/Dock");
        var user = await DockPortalTests.SignedInUserAsync(portal, scope);
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
        Task<string> CueAsync() => renderer.Dispatcher.InvokeAsync(async () =>
        {
            var rendered = await renderer.RenderComponentAsync<Signed>(ParameterView.FromDictionary(new Dictionary<string, object?> { [nameof(Signed.User)] = user }));
            return WebUtility.HtmlDecode(rendered.ToHtmlString());
        });

        Assert.DoesNotContain(phrase, await CueAsync(), StringComparison.Ordinal);
        Assert.True(scope.ServiceProvider.GetRequiredService<FrameHost>().Welcomed(Full));
        var cue = await CueAsync();
        Assert.Contains(phrase, cue, StringComparison.Ordinal);
        Assert.Contains(Full, cue, StringComparison.Ordinal);
        Assert.Contains("this portal", cue, StringComparison.Ordinal);

        // Switched off for the portal: no banner at all, though everything still works there.
        file.Edit(policy.Replace("\"FullApp\": true,", "\"FullApp\": true, \"ShowSecurityPhrase\": false,", StringComparison.Ordinal));
        var hosts = portal.Factory.Services.GetRequiredService<DockHosts>();
        for (var i = 0; i < 100 && hosts.Find(Full)!.ShowSecurityPhrase; i++)
        {
            await Task.Delay(50, Ct);
            await hosts.RefreshNowAsync();
        }

        Assert.Contains(Full, portal.Factory.Services.GetRequiredService<FrameAncestors>().FullAppOrigins);
        var hidden = await CueAsync();
        Assert.DoesNotContain(phrase, hidden, StringComparison.Ordinal);
        Assert.DoesNotContain("SHIP inside", hidden, StringComparison.Ordinal);
    }

    // A broker from before the setting doesn't send it.
    [Fact]
    public void A_paired_host_without_the_banner_setting_shows_it() =>
        Assert.True(JsonSerializer.Deserialize<DockHostGrant>(
            """{ "origin": "https://full.example.com", "name": "", "capabilities": [], "directorySearch": false, "allowConsole": true }""",
            ChannelProtocol.JsonOptions)!.ShowSecurityPhrase);

    /// <summary>The identity cue on Settings, Docking, as the signed-in admin sees it.</summary>
    private sealed class Signed : ComponentBase
    {
        [Parameter]
        public ClaimsPrincipal User { get; set; } = default!;

        protected override void BuildRenderTree(RenderTreeBuilder builder)
        {
            builder.OpenComponent<Microsoft.AspNetCore.Components.CascadingValue<Task<Microsoft.AspNetCore.Components.Authorization.AuthenticationState>>>(0);
            builder.AddComponentParameter(1, "Value", Task.FromResult(new Microsoft.AspNetCore.Components.Authorization.AuthenticationState(User)));
            builder.AddComponentParameter(2, "ChildContent", (RenderFragment)(content =>
            {
                content.OpenComponent<FramedIdentityCue>(0);
                content.AddComponentParameter(1, nameof(FramedIdentityCue.Path), "/settings/Dock");
                content.CloseComponent();
            }));
            builder.CloseComponent();
        }
    }

    [Theory]
    // A portal updated before its broker offers nothing the broker's upgrade could later override.
    [InlineData("AccountPages", false)]
    [InlineData("FullApp", true)]
    public void Everything_works_inside_is_offered_only_by_a_broker_that_knows_it(string lastSetting, bool offered)
    {
        var hosts = new SettingField
        {
            Key = "Hosts",
            Label = "Paired portals",
            Kind = SettingKind.GroupList,
            Fields = [new SettingField { Key = lastSetting, Label = lastSetting, Kind = SettingKind.Toggle }],
        };

        Assert.Equal(offered, DockPairing.OffersFullApp(new SettingsSection("Dock", "Docking", null, 77, "v1", [hosts], [])));
    }

    [Fact]
    public async Task The_portals_own_change_is_authorized_after_the_last_dialog_and_the_host_checked_again()
    {
        var file = new InMemoryPolicyFile(Policy);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        var hosts = portal.Factory.Services.GetRequiredService<DockHosts>();
        await hosts.RefreshNowAsync();
        using var browser = await DockPortalTests.SignInAsync(portal);
        await using var scope = portal.Factory.Services.CreateAsyncScope();
        ((Microsoft.AspNetCore.Components.Routing.IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>())
            .Initialize("http://localhost/", "http://localhost/settings/general");
        var user = await DockPortalTests.SignedInUserAsync(portal, scope);
        ((IHostEnvironmentAuthenticationStateProvider)scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>())
            .SetAuthenticationState(Task.FromResult(new AuthenticationState(user)));
        var host = scope.ServiceProvider.GetRequiredService<FrameHost>();
        var stepUp = scope.ServiceProvider.GetRequiredService<FramedStepUp>();
        var framed = new EmbedStart(true, true, true, true, null, true);
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
        var opened = System.Threading.Channels.Channel.CreateUnbounded<IDialogReference>();
        scope.ServiceProvider.GetRequiredService<IDialogService>().DialogInstanceAddedAsync += dialog =>
        {
            opened.Writer.TryWrite(dialog);
            return Task.CompletedTask;
        };
        Assert.True(host.Welcomed(Full));

        var authorized = 0;
        var admin = true;
        Func<Task> whileAuthorizing = () => Task.CompletedTask;
        async Task<bool> AuthorizeAsync()
        {
            authorized++;
            await whileAuthorizing();
            return admin;
        }

        async Task<Task<bool>> StartAsync() => await renderer.Dispatcher.InvokeAsync(async () =>
        {
            await renderer.RenderComponentAsync<Asking>(ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                [nameof(Asking.Ask)] = (Func<IDialogService, Task<bool>>)(dialogs => stepUp.ConfirmPortalChangeAsync(user, framed, dialogs, AuthorizeAsync)),
            }));
            return Asking.Last!;
        });
        async Task AnswerNextAsync()
        {
            var dialog = await opened.Reader.ReadAsync(Ct).AsTask().WaitAsync(TimeSpan.FromSeconds(10), Ct);
            await renderer.Dispatcher.InvokeAsync(() => dialog.Close(DialogResult.Ok(true)));
        }

        // The admin loses the right while the password dialog is open: authorization is asked only afterwards, and refuses.
        var asked = await StartAsync();
        Assert.Equal(0, authorized);
        admin = false;
        await AnswerNextAsync();
        Assert.False(await asked.WaitAsync(TimeSpan.FromSeconds(10), Ct));
        Assert.Equal(1, authorized);

        admin = true;
        asked = await StartAsync();
        await AnswerNextAsync();
        Assert.True(await asked.WaitAsync(TimeSpan.FromSeconds(10), Ct));

        // The host loses everything while the broker answers: the change still doesn't go ahead.
        whileAuthorizing = async () =>
        {
            file.Edit(Policy.Replace("\"AccountPages\": true, \"FullApp\": true }", "\"AccountPages\": true }", StringComparison.Ordinal));
            for (var i = 0; i < 100 && host.FullApp; i++)
            {
                await Task.Delay(50, Ct);
                await hosts.RefreshNowAsync();
            }
        };
        asked = await StartAsync();
        await AnswerNextAsync();
        // "This portal can't do this any more".
        await AnswerNextAsync();
        Assert.False(await asked.WaitAsync(TimeSpan.FromSeconds(10), Ct));
        Assert.Equal(3, authorized);
    }

    [Fact]
    public async Task A_Wasnt_me_form_already_open_in_a_frame_does_nothing_once_the_host_loses_everything()
    {
        IServiceProvider? brokerServices = null;
        var file = new InMemoryPolicyFile(Policy);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file,
            brokerServices: services => services.AddSingleton<ISecureLinkKey>(new FixedSecureLinkKey(3)), brokerBuilt: provider => brokerServices = provider);
        var hosts = portal.Factory.Services.GetRequiredService<DockHosts>();
        await hosts.RefreshNowAsync();
        var token = brokerServices!.GetRequiredService<SecureAccountLinks>().CreateToken(FakeDirectory.Jordan, TimeSpan.FromDays(7));
        using var visitor = portal.CreateBrowser();

        async Task<string> OpenAsync()
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"/secure-account?t={Uri.EscapeDataString(token)}", UriKind.Relative));
            request.Headers.Add("Sec-Fetch-Dest", "iframe");
            request.Headers.Add("Sec-Fetch-Site", "same-origin");
            request.Headers.Add("Cookie", $"{FrameAncestors.HostHintCookie}={Uri.EscapeDataString(Full)}");
            using var response = await visitor.SendAsync(request, Ct);
            return await response.Content.ReadAsStringAsync(Ct);
        }

        async Task<string?> PostAsync(string page, bool framed)
        {
            var fields = new Dictionary<string, string> { ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(page), ["token"] = token };
            if (framed)
            {
                fields["frameHost"] = WebUtility.HtmlDecode(Regex.Match(page, "name=\"frameHost\" value=\"([^\"]+)\"").Groups[1].Value);
            }

            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(SecureAccountEndpoints.PostPath, UriKind.Relative)) { Content = new FormUrlEncodedContent(fields) };
            request.Headers.Add("Sec-Fetch-Dest", framed ? "iframe" : "document");
            using var response = await visitor.SendAsync(request, Ct);
            return response.Headers.Location?.OriginalString;
        }

        var open = await OpenAsync();
        file.Edit(Policy.Replace("\"AccountPages\": true, \"FullApp\": true }", "\"AccountPages\": true }", StringComparison.Ordinal));
        for (var i = 0; i < 100 && portal.Factory.Services.GetRequiredService<FrameAncestors>().FullAppOrigins.Contains(Full); i++)
        {
            await Task.Delay(50, Ct);
            await hosts.RefreshNowAsync();
        }

        Assert.DoesNotContain(Full, portal.Factory.Services.GetRequiredService<FrameAncestors>().FullAppOrigins);

        var refused = await PostAsync(open, framed: true);
        var outside = await PostAsync(open, framed: false);

        Assert.Equal("/secure-account?result=own-window", refused);
        // The link wasn't used up: it still works outside the frame.
        Assert.Equal("/secure-account?result=done", outside);
    }

    [Fact]
    public async Task A_hand_edit_that_turns_everything_on_gets_a_security_phrase_and_without_one_nothing_widens()
    {
        const string off = """{ "Admin": { "Group": "SHIP Admins" }, "Dock": { "Hosts": [ { "Origin": "https://full.example.com", "AllowConsole": true, "AccountPages": true } ] } }""";
        var on = off.Replace("\"AccountPages\": true", "\"AccountPages\": true, \"FullApp\": true", StringComparison.Ordinal);
        var file = new FlakyPolicyFile(off);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        var hosts = portal.Factory.Services.GetRequiredService<DockHosts>();
        var ancestors = portal.Factory.Services.GetRequiredService<FrameAncestors>();

        // The phrase can't be written just now: the portal does no more than before.
        file.FailWrites = true;
        file.Edit(on);
        await hosts.RefreshNowAsync();
        var withheld = hosts.Find(Full)!;
        Assert.Equal((false, null), (withheld.FullApp, withheld.SecurityPhrase));
        Assert.DoesNotContain(Full, ancestors.FullAppOrigins);

        file.FailWrites = false;
        file.Edit(off);
        file.Edit(on);
        await hosts.RefreshNowAsync();
        var granted = hosts.Find(Full)!;
        Assert.True(granted.FullApp);
        Assert.Equal(3, granted.SecurityPhrase!.Split(' ').Length);
        Assert.Contains(granted.SecurityPhrase, file.Read(), StringComparison.Ordinal);
        Assert.Contains(Full, ancestors.FullAppOrigins);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Clearing_deletion_protection_is_recorded_at_once_though_nothing_is_then_deleted(bool unreadable)
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(Policy));
        var ou = portal.Directory.AddOu($"OU=Empty,{FakeDirectory.DomainDn}", protectedFromDeletion: true);
        using var browser = await DockPortalTests.SignInAsync(portal);
        await using var scope = portal.Factory.Services.CreateAsyncScope();
        ((Microsoft.AspNetCore.Components.Routing.IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>())
            .Initialize("http://localhost/", "http://localhost/admin/browse");
        var user = await DockPortalTests.SignedInUserAsync(portal, scope);
        ((IHostEnvironmentAuthenticationStateProvider)scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>())
            .SetAuthenticationState(Task.FromResult(new AuthenticationState(user)));
        var target = (await scope.ServiceProvider.GetRequiredService<Ship.Portal.Broker.AdminClient>().GetObjectAsync(user, ou, Ct)).Value!.Summary;
        if (unreadable)
        {
            // Saved, but the object can't be read afterwards (SavedButUnreadable).
            void FailAfterClearing() => portal.Directory.BeforeProtectionRead = () =>
            {
                if (!portal.Directory.LifecycleCalls.Any(call => call.StartsWith("unprotect", StringComparison.Ordinal)))
                {
                    FailAfterClearing();
                    return;
                }

                throw new InvalidOperationException("The connection to the DC dropped.");
            };
            FailAfterClearing();
        }

        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
        var opened = System.Threading.Channels.Channel.CreateUnbounded<IDialogReference>();
        scope.ServiceProvider.GetRequiredService<IDialogService>().DialogInstanceAddedAsync += dialog =>
        {
            opened.Writer.TryWrite(dialog);
            return Task.CompletedTask;
        };
        async Task<IDialogReference> NextAsync() => await opened.Reader.ReadAsync(Ct).AsTask().WaitAsync(TimeSpan.FromSeconds(10), Ct);
        var (cleared, deleted) = (0, 0);
        var parameters = new DialogParameters<DeleteDialog>
        {
            { x => x.Principal, user },
            { x => x.Target, target },
            { x => x.ProtectionCleared, (Func<Task>)(() => { cleared++; return Task.CompletedTask; }) },
            { x => x.Deleted, (Func<Task>)(() => { deleted++; return Task.CompletedTask; }) },
        };
        await renderer.Dispatcher.InvokeAsync(async () => await renderer.RenderComponentAsync<Asking>(ParameterView.FromDictionary(new Dictionary<string, object?>
        {
            [nameof(Asking.Ask)] = (Func<IDialogService, Task<bool>>)(async dialogs => (await dialogs.ShowAsync<DeleteDialog>("Delete", parameters)) is not null),
        })));
        var dialog = await NextAsync();
        for (var i = 0; i < 100 && dialog.Dialog is null; i++)
        {
            await Task.Delay(50, Ct);
        }

        var clearing = await renderer.Dispatcher.InvokeAsync(() => new
        {
            Task = (Task)typeof(DeleteDialog).GetMethod("ClearProtectionAsync", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(dialog.Dialog, null)!,
        });
        var confirm = await NextAsync();
        await renderer.Dispatcher.InvokeAsync(() => confirm.Close(DialogResult.Ok(true)));
        await clearing.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await renderer.Dispatcher.InvokeAsync(() => dialog.Close(DialogResult.Cancel()));

        Assert.Equal((1, 0), (cleared, deleted));
        Assert.Equal(["unprotect"], portal.Directory.LifecycleCalls.Select(call => call.Split(' ')[0]));
    }

    [Fact]
    // With two such portals no single host is known on the first load: the page offers to load again naming the welcomed one
    // (frame.js does that), and only that load has the form, whose post says which host it was.
    public async Task The_Wasnt_me_page_in_one_of_several_portals_names_its_host_before_it_can_post()
    {
        IServiceProvider? brokerServices = null;
        var policy = Policy.Replace($"\"Origin\": \"{Both}\", \"Capabilities\": [ \"theme\" ], \"AllowConsole\": true, \"AccountPages\": true",
            $"\"Origin\": \"{Both}\", \"Capabilities\": [ \"theme\" ], \"AllowConsole\": true, \"AccountPages\": true, \"FullApp\": true", StringComparison.Ordinal);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(policy),
            brokerServices: services => services.AddSingleton<ISecureLinkKey>(new FixedSecureLinkKey(3)), brokerBuilt: provider => brokerServices = provider);
        await portal.Factory.Services.GetRequiredService<DockHosts>().RefreshNowAsync();
        Assert.Equal([Full, Both], portal.Factory.Services.GetRequiredService<FrameAncestors>().FullAppOrigins);
        var token = brokerServices!.GetRequiredService<SecureAccountLinks>().CreateToken(FakeDirectory.Jordan, TimeSpan.FromDays(7));
        using var visitor = portal.CreateBrowser();

        async Task<string> OpenAsync(string? hint)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"/secure-account?t={Uri.EscapeDataString(token)}", UriKind.Relative));
            request.Headers.Add("Sec-Fetch-Dest", "iframe");
            request.Headers.Add("Sec-Fetch-Site", "same-origin");
            if (hint is not null)
            {
                request.Headers.Add("Cookie", $"{FrameAncestors.HostHintCookie}={Uri.EscapeDataString(hint)}");
            }

            using var response = await visitor.SendAsync(request, Ct);
            return await response.Content.ReadAsStringAsync(Ct);
        }

        var first = await OpenAsync(null);
        var named = await OpenAsync(Both);

        Assert.DoesNotContain("Secure my account", first, StringComparison.Ordinal);
        Assert.Contains("data-ship-frame-check=\"full-app\"", first, StringComparison.Ordinal);
        var frameHost = WebUtility.HtmlDecode(Regex.Match(named, "name=\"frameHost\" value=\"([^\"]+)\"").Groups[1].Value);
        using var post = new HttpRequestMessage(HttpMethod.Post, new Uri(SecureAccountEndpoints.PostPath, UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(named), ["token"] = token, ["frameHost"] = frameHost,
            }),
        };
        post.Headers.Add("Sec-Fetch-Dest", "iframe");
        using var done = await visitor.SendAsync(post, Ct);
        Assert.Equal("/secure-account?result=done", done.Headers.Location?.OriginalString);
    }

    [Fact]
    public void Turning_everything_on_or_off_in_Docking_settings_is_noticed_for_its_own_audit_event()
    {
        static SettingsSection Section(string hosts) => new(
            "Dock", "Docking", null, 77, "v1",
            [new SettingField { Key = "Hosts", Label = "Paired portals", Kind = SettingKind.GroupList, Value = JsonElement.Parse(hosts) }], []);

        var changes = DockPairing.FullAppChanges(
            Section($$"""[ { "Origin": "{{Full}}", "FullApp": true }, { "Origin": "{{Both}}" } ]"""),
            Section($$"""[ { "Origin": "{{Full}}", "FullApp": false }, { "Origin": "{{Both}}", "FullApp": true } ]"""));

        Assert.Equal([(Full, false), (Both, true)], changes);
        // The banner is on unless it says false, and removing a portal isn't turning it off.
        Assert.Equal([(Full, false), (Console, false)], DockPairing.ShowSecurityPhraseChanges(
            Section($$"""[ { "Origin": "{{Full}}" }, { "Origin": "{{Both}}", "ShowSecurityPhrase": true }, { "Origin": "{{Account}}" } ]"""),
            Section($$"""[ { "Origin": "{{Full}}", "ShowSecurityPhrase": false }, { "Origin": "{{Both}}" }, { "Origin": "{{Console}}", "ShowSecurityPhrase": false } ]""")));
    }
}
