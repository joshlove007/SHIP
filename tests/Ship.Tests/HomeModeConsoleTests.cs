using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.People;
using Ship.Portal.Components.Admin;
using Ship.Portal.Components.Settings;
using Ship.Portal.Favorites;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>What Home mode moves up front and what it tucks under Advanced, without deleting anything.</summary>
public class HomeModeConsoleTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    [Fact]
    public void Company_AD_keeps_the_console_menu_exactly_as_it_was()
    {
        Assert.Same(AdminShell.Sections, AdminShell.SectionsFor(ShipMode.CompanyAd));
    }

    [Fact]
    public void Home_mode_puts_people_and_groups_first_and_every_other_section_under_Advanced()
    {
        var home = AdminShell.SectionsFor(ShipMode.Home);

        // Nothing is dropped; Connect an app is added, up front.
        Assert.Equal(AdminShell.Sections.Select(section => section.Href).Append("/admin/apps/connect").Order(), home.Select(section => section.Href).Order());
        Assert.Equal(["/admin/users", "/admin/groups", "/admin/registrations", "/admin/apps/connect"], home.Where(section => section.Group != AdminShell.AdvancedGroup).Select(section => section.Href));
        Assert.Equal("People", home.First(section => section.Href == "/admin/users").Label);
        Assert.All(home.Where(section => section.Href is not ("/admin/users" or "/admin/groups" or "/admin/registrations" or "/admin/apps/connect")), section => Assert.Equal(AdminShell.AdvancedGroup, section.Group));
    }

    [Fact]
    public void Home_mode_moves_the_enterprise_settings_under_Advanced_and_keeps_the_rest_where_they_were()
    {
        foreach (var key in new[] { "AdminDelegation", "Helpdesk", "PasswordPolicies", "RecycleBin", "Queries" })
        {
            Assert.Equal("Advanced", SettingsMenu.GroupOf(key, ShipMode.Home));
            Assert.Equal(SettingsMenu.GroupOf(key), SettingsMenu.GroupOf(key, ShipMode.CompanyAd));
        }

        foreach (var key in SettingsMenu.KnownKeys.Except(SettingsMenu.HomeAdvancedKeys, StringComparer.OrdinalIgnoreCase))
        {
            Assert.Equal(SettingsMenu.GroupOf(key), SettingsMenu.GroupOf(key, ShipMode.Home));
        }

        Assert.All(SettingsMenu.HomeAdvancedKeys, key => Assert.Contains(key, SettingsMenu.KnownKeys, StringComparer.OrdinalIgnoreCase));
    }

    [Fact]
    public void Family_joins_the_main_menus_in_home_mode_only_while_family_accounts_are_on()
    {
        string Group(ShipMode mode, bool familyOn) => AdminShell.SectionsFor(mode, familyOn).Single(section => section.Href == "/admin/family").Group;

        Assert.Equal("People and groups", Group(ShipMode.Home, familyOn: true));
        Assert.Equal(AdminShell.AdvancedGroup, Group(ShipMode.Home, familyOn: false));
        Assert.Same(AdminShell.Sections, AdminShell.SectionsFor(ShipMode.CompanyAd, familyOn: true));
        Assert.Equal(["/admin/users", "/admin/groups", "/admin/registrations", "/admin/family", "/admin/apps/connect"],
            AdminShell.SectionsFor(ShipMode.Home, familyOn: true).Where(section => section.Group != AdminShell.AdvancedGroup).Select(section => section.Href));

        Assert.Equal("Registration & profile", SettingsMenu.GroupOf("Family", ShipMode.Home, familyOn: true));
        Assert.Equal("Advanced", SettingsMenu.GroupOf("Family", ShipMode.Home, familyOn: false));
        Assert.Equal("Advanced", SettingsMenu.GroupOf("Family", ShipMode.CompanyAd, familyOn: true));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Home_mode_drops_the_company_fields_from_a_user_and_follows_family_accounts(bool familyOn)
    {
        var policy = new Dictionary<string, string?>(AdminPolicy);
        if (familyOn)
        {
            policy["Family:Enabled"] = "true";
            policy["Family:KidOus:0"] = "OU=Kids," + FakeDirectory.DomainDn;
        }

        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;
        var user = $"/admin/users/{FakeDirectory.Ann.Summary.Id:D}";
        async Task<string> GetAsync(string path) => WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(path, UriKind.Relative), ct));

        var companyUser = await GetAsync(user);
        var companyTab = await GetAsync(user + "?tab=organization");
        portal.Factory.Services.GetRequiredService<ShipModeStore>().Save(new ModeChoice(ShipMode.Home));
        var homeUser = await GetAsync(user);
        var homeTab = await GetAsync(user + "?tab=organization");
        var settings = await GetAsync("/settings");

        Assert.Contains("Contact & organization", companyUser, StringComparison.Ordinal);
        Assert.Contains("<dt>Job title</dt>", companyUser, StringComparison.Ordinal);
        Assert.Contains("Direct reports", companyTab, StringComparison.Ordinal);

        Assert.DoesNotContain("Contact & organization", homeUser, StringComparison.Ordinal);
        Assert.DoesNotContain("Job title", homeUser, StringComparison.Ordinal);
        Assert.DoesNotContain("Department", homeUser, StringComparison.Ordinal);
        Assert.Contains("<dt>First name</dt>", homeUser, StringComparison.Ordinal);
        Assert.Contains("<dt>Last name</dt>", homeUser, StringComparison.Ordinal);
        Assert.Contains("Engineer · IT", companyUser, StringComparison.Ordinal);
        Assert.DoesNotContain("Engineer · IT", homeUser, StringComparison.Ordinal);
        // Parent and children only exist while family accounts are on.
        Assert.Equal(familyOn, homeTab.Contains("Children", StringComparison.Ordinal));
        Assert.Equal(familyOn, homeTab.Contains("Parent", StringComparison.Ordinal));
        Assert.Equal(!familyOn, homeTab.Contains("Direct reports", StringComparison.Ordinal));
        Assert.DoesNotContain("Job title", homeTab, StringComparison.Ordinal);
        Assert.DoesNotContain("Company", homeTab, StringComparison.Ordinal);

        // Family's entries are above Advanced only while family accounts are on.
        Assert.Equal(familyOn, homeUser.IndexOf("href=\"/admin/family\"", StringComparison.Ordinal) < homeUser.IndexOf(">Advanced<", StringComparison.Ordinal));
        Assert.Equal(familyOn, settings.IndexOf("href=\"/settings/Family\"", StringComparison.Ordinal) < settings.IndexOf(">Advanced<", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Home_mode_shows_secretary_parents_while_family_is_on_and_the_manager_while_it_is_off(bool familyOn)
    {
        var policy = new Dictionary<string, string?>(AdminPolicy)
        {
            ["Family:ParentAttribute"] = "Secretary",
            ["Family:KidOus:0"] = FakeDirectory.KidsOu,
        };
        if (familyOn)
        {
            policy["Family:Enabled"] = "true";
        }

        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        var (kid, _) = portal.Directory.AddKid(1, "Emma Langley", "emma", parentDn: null);
        portal.Directory.SetSecretary(kid, FakeDirectory.Ann.DistinguishedName);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;
        async Task<string> TabAsync(Guid id) =>
            WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{id:D}?tab=organization", UriKind.Relative), ct));

        portal.Factory.Services.GetRequiredService<ShipModeStore>().Save(new ModeChoice(ShipMode.Home));
        var kidTab = await TabAsync(kid);
        var parentTab = await TabAsync(FakeDirectory.Ann.Summary.Id);

        if (familyOn)
        {
            Assert.Contains("aria-label=\"Parents\"", kidTab, StringComparison.Ordinal);
            Assert.Contains("Ann Example</a>", kidTab, StringComparison.Ordinal);
            Assert.Contains("aria-label=\"Children\"", parentTab, StringComparison.Ordinal);
            Assert.Contains("Emma Langley</a>", parentTab, StringComparison.Ordinal);
            Assert.DoesNotContain("Nothing set.</p><h3", kidTab, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains(">Manager<", kidTab, StringComparison.Ordinal);
            Assert.DoesNotContain("Parent", kidTab, StringComparison.Ordinal);
            Assert.DoesNotContain("Children", parentTab, StringComparison.Ordinal);
            Assert.Contains("Direct reports", parentTab, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Home_mode_shows_a_plain_person_page_until_the_admin_turns_on_Advanced()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;
        var ann = FakeDirectory.Ann;
        async Task<string> GetAsync(string query = "") =>
            WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{ann.Summary.Id:D}{query}", UriKind.Relative), ct));
        portal.Factory.Services.GetRequiredService<ShipModeStore>().Save(new ModeChoice(ShipMode.Home));

        var plain = await GetAsync();
        // A tab the plain page doesn't have shows the overview.
        var asked = await GetAsync("?tab=attributes");

        Assert.Contains("Their apps", plain, StringComparison.Ordinal);
        Assert.Contains(">Devices<", plain, StringComparison.Ordinal);
        foreach (var page in new[] { plain, asked })
        {
            Assert.DoesNotContain(ann.DistinguishedName, page, StringComparison.Ordinal);
            Assert.DoesNotContain("All attributes", page, StringComparison.Ordinal);
            Assert.DoesNotContain("<dt>Location</dt>", page, StringComparison.Ordinal);
            Assert.DoesNotContain("SHIP sessions", page, StringComparison.Ordinal);
        }

        var advanced = portal.Factory.Services.GetRequiredService<AdvancedView>();
        var admin = Principal(FakeDirectory.Jordan.Sid);
        Assert.False(advanced.IsOn(admin));
        Assert.True(advanced.Set(admin, true));

        var full = await GetAsync();
        Assert.Contains(ann.DistinguishedName, full, StringComparison.Ordinal);
        Assert.Contains("All attributes", full, StringComparison.Ordinal);
        Assert.Contains("<dt>Location</dt>", full, StringComparison.Ordinal);
        // It's per admin.
        Assert.False(advanced.IsOn(Principal(FakeDirectory.Ann.Summary.Sid)));

        Assert.True(advanced.Set(admin, false));
        Assert.DoesNotContain("All attributes", await GetAsync(), StringComparison.Ordinal);
    }

    private static ClaimsPrincipal Principal(string sid) => new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, sid)], "test"));

    [Fact]
    public async Task People_in_home_mode_neither_searches_nor_shows_job_title_or_department()
    {
        var policy = new Dictionary<string, string?>(AdminPolicy) { ["People:Enabled"] = "true" };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;
        async Task<string> GetAsync(string path) => WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(path, UriKind.Relative), ct));

        var company = await GetAsync("/people");
        portal.Factory.Services.GetRequiredService<ShipModeStore>().Save(new ModeChoice(ShipMode.Home));
        var home = await GetAsync("/people");
        var start = await GetAsync("/");

        Assert.Contains("Find colleagues by name, email address, job title or department.", company, StringComparison.Ordinal);
        Assert.Contains("Find people by name or email address.", home, StringComparison.Ordinal);
        Assert.DoesNotContain("job title", home, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("department", home, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("colleague", start, StringComparison.OrdinalIgnoreCase);

        var all = new PeopleScope(new PeoplePolicy(), []);
        var personal = all.WithoutCompanyAttributes();
        string[] companyAttributes = ["title", "department", "company"];
        Assert.Contains("department", all.SearchAttributes);
        Assert.Empty(personal.SearchAttributes.Intersect(companyAttributes));
        Assert.Empty(personal.DetailAttributes.Intersect(companyAttributes));
        Assert.Empty(personal.CardAttributes.Intersect(companyAttributes));
        Assert.Contains("mail", personal.SearchAttributes);
        Assert.Equal(all.VisibilityFilter, personal.VisibilityFilter);
    }

    [Fact]
    public async Task The_console_and_settings_change_shape_with_the_mode_and_lose_nothing()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;
        var modes = portal.Factory.Services.GetRequiredService<ShipModeStore>();

        var companyAdmin = await browser.GetStringAsync(new Uri("/admin/users", UriKind.Relative), ct);
        var companySettings = await browser.GetStringAsync(new Uri("/settings", UriKind.Relative), ct);
        modes.Save(new ModeChoice(ShipMode.Home));
        var homeAdmin = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin/users", UriKind.Relative), ct));
        var homeSettings = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings", UriKind.Relative), ct));

        Assert.Contains("Directory admin", companyAdmin, StringComparison.Ordinal);
        Assert.DoesNotContain("ship-admin-nav-advanced", companyAdmin, StringComparison.Ordinal);
        Assert.DoesNotContain("ship-settings-nav-advanced", companySettings, StringComparison.Ordinal);

        Assert.Contains("People and apps", homeAdmin, StringComparison.Ordinal);
        Assert.Contains("ship-admin-nav-advanced", homeAdmin, StringComparison.Ordinal);
        Assert.True(homeAdmin.IndexOf("href=\"/admin/groups\"", StringComparison.Ordinal) < homeAdmin.IndexOf(">Advanced<", StringComparison.Ordinal));
        Assert.True(homeAdmin.IndexOf(">Advanced<", StringComparison.Ordinal) < homeAdmin.IndexOf("href=\"/admin/computers\"", StringComparison.Ordinal));
        Assert.Contains("ship-settings-nav-advanced", homeSettings, StringComparison.Ordinal);
        Assert.True(homeSettings.IndexOf(">Advanced<", StringComparison.Ordinal) < homeSettings.IndexOf("href=\"/settings/AdminDelegation\"", StringComparison.Ordinal));
    }
}
