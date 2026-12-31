using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Ship.Portal.Components.Admin;
using Ship.Portal.Components.Settings;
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
        Assert.Equal(["/admin/users", "/admin/groups", "/admin/apps/connect"], home.Where(section => section.Group != AdminShell.AdvancedGroup).Select(section => section.Href));
        Assert.Equal("People", home.First(section => section.Href == "/admin/users").Label);
        Assert.All(home.Where(section => section.Href is not ("/admin/users" or "/admin/groups" or "/admin/apps/connect")), section => Assert.Equal(AdminShell.AdvancedGroup, section.Group));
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
    public void Home_mode_starts_the_authenticator_step_with_codes_required_for_admins_and_nothing_else()
    {
        var defaults = SetupWizard.HomeDefaults(SetupWizard.Authenticator, ShipMode.Home);

        Assert.Equal(["Enabled", "SignIn"], defaults.Keys.Order());
        Assert.True(defaults["Enabled"]!.GetValue<bool>());
        Assert.Equal("RequiredForAdmins", defaults["SignIn"]!.GetValue<string>());
        Assert.Empty(SetupWizard.HomeDefaults(SetupWizard.Authenticator, ShipMode.CompanyAd));
        Assert.Empty(SetupWizard.HomeDefaults(SetupWizard.Mail, ShipMode.Home));
    }

    [Fact]
    public async Task The_console_and_settings_change_shape_with_the_mode_and_lose_nothing()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "josh.lovelace", FakeDirectory.Password)).Dispose();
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
