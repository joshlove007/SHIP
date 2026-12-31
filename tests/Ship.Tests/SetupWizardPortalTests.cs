using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Components.Setup;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class SetupWizardPortalTests
{
    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal, string username = "jordan.langley")
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, username, FakeDirectory.Password)).Dispose();
        return browser;
    }

    private static async Task<PortalWithBroker> FreshInstallAsync(string? policy = null)
    {
        var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(policy));
        portal.Directory.GroupMembers["Domain Admins"] = [FakeDirectory.Jordan.Sid];
        return portal;
    }

    private static SettingsSection Section(string key, params string[] written) =>
        new(key, key, null, 0, "v", [], [], Written: written);

    [Fact]
    public void The_wizard_goes_from_signing_in_through_the_household_sections_to_a_summary()
    {
        Assert.Equal(
            ["signin", "admin", "import", "signin-security", "admin-access", "recovery", "registration", "mail", "more", "summary"],
            SetupWizard.Steps.Select(step => step.Key));
        Assert.Equal(["admin", "signin-security", "admin-access", "recovery", "registration", "mail"], SetupWizard.Steps.Where(step => step.Tracked).Select(step => step.Key));
        Assert.Null(SetupWizard.Previous(SetupWizard.AdminGroup));
        Assert.Equal(SetupWizard.Import, SetupWizard.Next(SetupWizard.AdminGroup));
        Assert.Null(SetupWizard.Next(SetupWizard.Summary));
    }

    [Fact]
    public void Progress_comes_from_what_policy_json_has()
    {
        var fresh = SetupWizard.Progress([]);
        Assert.Equal(SetupWizard.AdminGroup, fresh.ResumeAt);
        Assert.Equal(6, fresh.Remaining.Count);

        // A beta install with Admin:Group written by hand picks up at the import.
        var handWritten = SetupWizard.Progress([Section("Admin", "Group")]);
        Assert.True(handWritten.IsDone(SetupWizard.AdminGroup));
        Assert.Equal(SetupWizard.Import, handWritten.ResumeAt);

        // Anything later set up means the import is behind them; "Admin access" needs AllowedNetworks written, not just Admin.
        var partway = SetupWizard.Progress([Section("Admin", "Group", "ProtectedActionMaxSignInAge"), Section("Authenticator"), Section("Registration", "Enabled")]);
        Assert.True(partway.IsDone(SetupWizard.Import));
        Assert.False(partway.IsDone(SetupWizard.Networks));
        Assert.Equal(SetupWizard.Networks, partway.ResumeAt);
        Assert.Equal(new[] { SetupWizard.Networks, SetupWizard.Recovery, SetupWizard.Mail }, partway.Remaining);

        var done = SetupWizard.Progress([Section("Admin", "Group", "AllowedNetworks"), Section("Authenticator"), Section("Recovery"), Section("Registration"), Section("Mail", "Host")]);
        Assert.True(done.IsComplete);
        Assert.Equal(SetupWizard.Summary, done.ResumeAt);

        // A section policy.json doesn't have (Written null) is never done, whatever its values.
        Assert.False(SetupWizard.Progress([new SettingsSection("Mail", "Mail", null, 0, "v", [], [])]).IsDone(SetupWizard.Mail));
    }

    [Theory]
    // A fresh install: SignIn's default is "Optional", but with apps off nobody is asked, so the wizard shows (and sums up) Never.
    [InlineData(false, "Optional", "Off", "Never (authenticator apps are off)")]
    [InlineData(false, "RequiredForAdmins", "Off", "Never (authenticator apps are off)")]
    [InlineData(true, "Off", "Off", "Never at sign-in; people may set up an app for password recovery")]
    [InlineData(true, "Optional", "Optional", "Ask for a code: label")]
    [InlineData(true, "RequiredForEveryone", "RequiredForEveryone", "Ask for a code: label")]
    [InlineData(true, null, "Off", "Never at sign-in; people may set up an app for password recovery")]
    public void The_authenticator_choice_comes_from_Enabled_and_SignIn_together(bool enabled, string? signIn, string choice, string summary)
    {
        Assert.Equal(choice, SetupWizard.AuthenticatorChoice(enabled, signIn));
        Assert.Equal(summary, SetupWizard.AuthenticatorSummary(enabled, signIn, "label"));
    }

    [Fact]
    public void Only_from_networks_I_pick_needs_a_network_and_only_From_anywhere_saves_an_empty_list()
    {
        Assert.NotNull(SetupWizard.NetworksProblem(restrict: true, []));
        Assert.Null(SetupWizard.NetworksProblem(restrict: true, ["192.168.1.0/24"]));
        Assert.Null(SetupWizard.NetworksProblem(restrict: false, []));
    }

    [Fact]
    public void Errors_on_settings_a_choice_hides_are_listed_under_the_step()
    {
        var registration = new SettingsSection("Registration", "Registration", null, 0, "v",
            [
                new SettingField { Key = "Enabled", Label = "Let people create accounts", Kind = SettingKind.Toggle },
                new SettingField { Key = "CreateIn", Label = "Create accounts in", Kind = SettingKind.Text },
            ],
            []);
        var errors = new Dictionary<string, string>(StringComparer.Ordinal) { ["CreateIn"] = "There's no such OU." };

        // Registration turned off hides Create accounts in, so a save that fails only on it still says why.
        Assert.Equal(["Create accounts in: There's no such OU."],
            WizardSectionStep.ErrorsNotShown(errors, SetupWizard.OnScreen(SetupWizard.Registration, enabled: false, null, restricting: false), registration));
        Assert.Empty(WizardSectionStep.ErrorsNotShown(errors, SetupWizard.OnScreen(SetupWizard.Registration, enabled: true, null, restricting: false), registration));

        // The sign-in choice is radio buttons without an error of their own; the deadline only shows while a code is required.
        Assert.Equal(["EnrollmentDeadline"], SetupWizard.OnScreen(SetupWizard.Authenticator, enabled: true, "RequiredForAdmins", restricting: false));
        Assert.Empty(SetupWizard.OnScreen(SetupWizard.Authenticator, enabled: true, "Optional", restricting: false));
        Assert.Empty(SetupWizard.OnScreen(SetupWizard.Networks, enabled: false, null, restricting: false));
    }

    [Fact]
    public async Task A_section_step_shows_the_warning_Settings_shows_at_the_top_of_the_section()
    {
        using var factory = new PortalFactory();
        var details = new SettingsSection("Authenticator", "Authenticator", null, 0, "v", [], [],
            Warning: "The authenticator key is missing, so some accounts sign in with only a password.");

        var html = await RenderAsync<WizardSectionStep>(factory, "/setup/wizard/signin-security", new()
        {
            ["User"] = new ClaimsPrincipal(new ClaimsIdentity("test")),
            ["Details"] = details,
            ["Shown"] = (Func<WizardDraft, IReadOnlyList<string>>)(_ => []),
            ["Next"] = "/setup/wizard/admin-access",
            ["ChildContent"] = (RenderFragment<WizardDraft>)(_ => _ => { }),
        });

        Assert.Contains("The authenticator key is missing, so some accounts sign in with only a password.", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_setup_page_reached_by_navigating_inside_the_app_loads_again_as_a_request()
    {
        using var factory = new PortalFactory();

        // No HttpContext and nothing carried over from a request: as after Settings' Open setup.
        var reload = await Assert.ThrowsAsync<NavigationException>(() => RenderAsync<Ship.Portal.Components.Pages.Setup>(factory, "/setup", []));

        Assert.Equal("http://localhost/setup", reload.Location);
    }

    [Theory]
    [InlineData("192.168.1.20", "192.168.1.0/24")]
    [InlineData("::ffff:10.1.2.3", "10.1.2.0/24")]
    [InlineData("fd00:1:2:3:4:5:6:7", "fd00:1:2:3::/64")]
    [InlineData(null, null)]
    [InlineData("192.168.010.1", null)]
    public void The_suggested_network_is_the_one_around_the_address_SHIP_vouches_for(string? address, string? expected) =>
        Assert.Equal(expected, SetupWizard.SuggestNetwork(address));

    [Fact]
    public void Where_nothing_is_chosen_yet_the_wizard_starts_on_what_it_recommends()
    {
        var defaults = SetupWizard.Recommended(SetupWizard.Authenticator, Section("Authenticator") with { Written = null }, address: null);

        Assert.True(defaults["Enabled"]!.GetValue<bool>());
        Assert.Equal("RequiredForAdmins", defaults["SignIn"]!.GetValue<string>());
        Assert.Empty(SetupWizard.Recommended(SetupWizard.Mail, Section("Mail") with { Written = null }, "192.168.1.20"));
    }

    [Theory]
    // A home or office network is filled in; an internet address, or this computer, is left for the admin to decide.
    [InlineData("192.168.1.20", "192.168.1.0/24")]
    [InlineData("::ffff:10.1.2.3", "10.1.2.0/24")]
    [InlineData("fd00:1:2:3:4:5:6:7", "fd00:1:2:3::/64")]
    [InlineData("203.0.113.5", null)]
    [InlineData("2001:db8::5", null)]
    [InlineData("127.0.0.1", null)]
    [InlineData("::1", null)]
    [InlineData("fe80::1", null)]
    [InlineData("169.254.1.2", null)]
    [InlineData("172.18.0.1", null)]
    [InlineData(null, null)]
    public void Admin_access_starts_limited_to_the_admins_own_network_only_when_that_is_a_private_one(string? address, string? expected)
    {
        // The Admin section is already there (the admin group), with no networks chosen.
        var defaults = SetupWizard.Recommended(SetupWizard.Networks, Section("Admin", "Group"), address);

        Assert.Equal(expected, defaults.TryGetValue("AllowedNetworks", out var networks) ? networks!.AsArray().Single()!.GetValue<string>() : null);
    }

    [Fact]
    public void What_an_install_has_already_chosen_is_never_replaced()
    {
        Assert.Empty(SetupWizard.Recommended(SetupWizard.Authenticator, Section("Authenticator"), "192.168.1.20"));
        Assert.Empty(SetupWizard.Recommended(SetupWizard.Networks, Section("Admin", "Group", "AllowedNetworks"), "192.168.1.20"));
    }

    [Fact]
    public async Task The_summary_says_Off_for_what_was_left_off()
    {
        await using var portal = await FreshInstallAsync("""
            { "Admin": { "Group": "SHIP Admins", "AllowedNetworks": [] }, "Authenticator": {}, "Recovery": {}, "Registration": {}, "Mail": {} }
            """);
        using var browser = await SignInAsync(portal);

        var summary = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup/wizard/summary", UriKind.Relative), TestContext.Current.CancellationToken));

        foreach (var title in new[] { "Sign-in and authenticator", "Password recovery", "Registration", "Mail" })
        {
            Assert.Contains($"<b>{title}</b> <span class=\"ship-badge ship-badge-neutral\">Off</span>", summary, StringComparison.Ordinal);
        }

        Assert.Contains("<b>Admin access</b> <span class=\"ship-badge ship-badge-success\">Set up</span>", summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Once_the_broker_is_paired_the_setup_page_moves_on_to_signing_in()
    {
        await using var portal = await FreshInstallAsync();
        portal.Factory.Services.GetRequiredService<BrokerTrustStore>().Trust(new string('a', 64), DateTimeOffset.UtcNow);
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        var setup = await browser.GetStringAsync(new Uri("/setup", UriKind.Relative), ct);
        using var wizard = await browser.GetAsync(new Uri("/setup/wizard", UriKind.Relative), ct);

        Assert.Contains("The broker is paired", setup, StringComparison.Ordinal);
        Assert.Contains("href=\"/setup/wizard\"", setup, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Redirect, wizard.StatusCode);
        Assert.StartsWith("http://localhost/signin?returnUrl=%2Fsetup%2Fwizard", wizard.Headers.Location?.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_fresh_install_starts_at_the_admin_group_and_a_domain_administrator_sets_it_there()
    {
        await using var portal = await FreshInstallAsync();
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var start = await browser.GetAsync(new Uri("/setup/wizard", UriKind.Relative), ct);
        using var later = await browser.GetAsync(new Uri("/setup/wizard/mail", UriKind.Relative), ct);
        var admin = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup/wizard/admin", UriKind.Relative), ct));

        Assert.Equal("/setup/wizard/admin", start.Headers.Location?.AbsolutePath);
        Assert.Equal("/setup/wizard/admin", later.Headers.Location?.AbsolutePath);
        Assert.Contains("Use this group", admin, StringComparison.Ordinal);
        Assert.Contains("Domain Admins", admin, StringComparison.Ordinal);
        Assert.Contains("ship-wizard-locked", admin, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_admin_group_step_suggests_the_domains_own_name_for_Domain_Admins()
    {
        await using var portal = await FreshInstallAsync();
        portal.Directory.DomainAdminsName = "Domänen-Admins";
        using var browser = await SignInAsync(portal);

        var admin = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup/wizard/admin", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("value=\"Domänen-Admins\"", admin, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Someone_who_is_not_a_domain_administrator_is_told_who_finishes_setup()
    {
        await using var portal = await FreshInstallAsync();
        portal.Directory.DomainAdministrators.Clear();
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var response = await browser.GetAsync(new Uri("/setup/wizard/admin", UriKind.Relative), ct);
        var page = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(ct));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("A domain administrator finishes setup", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Use this group", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_install_with_an_admin_group_written_by_hand_picks_up_after_it_and_shows_each_step()
    {
        await using var portal = await FreshInstallAsync("""{ "Admin": { "Group": "SHIP Admins" } }""");
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var start = await browser.GetAsync(new Uri("/setup/wizard", UriKind.Relative), ct);
        var admin = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup/wizard/admin", UriKind.Relative), ct));
        var authenticator = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup/wizard/signin-security", UriKind.Relative), ct));
        var networks = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup/wizard/admin-access", UriKind.Relative), ct));
        var registration = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup/wizard/registration", UriKind.Relative), ct));
        var mail = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup/wizard/mail", UriKind.Relative), ct));
        var summary = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup/wizard/summary", UriKind.Relative), ct));

        Assert.Equal("/setup/wizard/import", start.Headers.Location?.AbsolutePath);
        Assert.Contains("SHIP's admin group is <b>SHIP Admins</b>", admin, StringComparison.Ordinal);
        foreach (var choice in new[] { "Never", "Everyone who has set one up", "Required for admins", "Required for everyone" })
        {
            Assert.Contains(choice, authenticator, StringComparison.Ordinal);
        }

        Assert.Contains("From anywhere", networks, StringComparison.Ordinal);
        Assert.Contains("TrustedProxyNetworks", networks, StringComparison.Ordinal);
        Assert.Contains("Let people create accounts", registration, StringComparison.Ordinal);
        Assert.Contains("Server", mail, StringComparison.Ordinal);
        Assert.Contains("Do this later", mail, StringComparison.Ordinal);
        Assert.Matches("<b>Admin group</b> <span class=\"ship-badge ship-badge-success\">Set up</span>", summary);
        Assert.Matches("<b>Mail</b> <span class=\"ship-badge ship-badge-neutral\">Not yet</span>", summary);
        Assert.Contains("Never (authenticator apps are off)", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("Ask for a code", summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Admins_see_what_is_left_on_Home_until_they_hide_it_and_others_never_do()
    {
        await using var portal = await FreshInstallAsync("""{ "Admin": { "Group": "SHIP Admins" }, "Mail": { "Host": "mail.example.test" } }""");
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var home = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct));
        using var hidden = new HttpRequestMessage(HttpMethod.Get, new Uri("/", UriKind.Relative));
        hidden.Headers.Add("Cookie", $"{SetupWizard.HiddenCookie}=1");
        using var hiddenResponse = await browser.SendAsync(hidden, ct);
        var afterHiding = await hiddenResponse.Content.ReadAsStringAsync(ct);

        Assert.Contains("Finish setting up SHIP", home, StringComparison.Ordinal);
        Assert.Contains("href=\"/setup/wizard/recovery\"", home, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/setup/wizard/mail\"", home, StringComparison.Ordinal);
        Assert.Contains("href=\"/setup/wizard/signin-security\"", home, StringComparison.Ordinal);
        Assert.DoesNotContain("Finish setting up SHIP", afterHiding, StringComparison.Ordinal);

        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        using var other = await SignInAsync(portal);
        Assert.DoesNotContain("Finish setting up SHIP", await other.GetStringAsync(new Uri("/", UriKind.Relative), ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_finished_setup_leaves_Home_alone()
    {
        await using var portal = await FreshInstallAsync("""
            { "Admin": { "Group": "SHIP Admins", "AllowedNetworks": [] }, "Authenticator": {}, "Recovery": {}, "Registration": {}, "Mail": {} }
            """);
        using var browser = await SignInAsync(portal);

        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.DoesNotContain("Finish setting up SHIP", home, StringComparison.Ordinal);
    }

    private static async Task<string> RenderAsync<TComponent>(PortalFactory factory, string path, Dictionary<string, object?> parameters)
        where TComponent : IComponent
    {
        await using var scope = factory.Services.CreateAsyncScope();
        ((IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>()).Initialize("http://localhost/", $"http://localhost{path}");
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
        var html = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<TComponent>(ParameterView.FromDictionary(parameters))).ToHtmlString());
        return WebUtility.HtmlDecode(html);
    }
}
