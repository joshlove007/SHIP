using Ship.Broker.Core.Settings;
using Ship.Portal.Components.Settings;
using Ship.Portal.Settings;

namespace Ship.Tests;

/// <summary>The areas the Settings menu groups its sections into.</summary>
public class SettingsAreasTests
{
    // Every section the broker has, from the name each policy declares.
    private static readonly List<string> SectionKeys = typeof(SettingsSectionAttribute).Assembly.GetTypes()
        .Where(type => type.IsDefined(typeof(SettingsSectionAttribute), inherit: false))
        .Select(type => (string?)type.GetField("SectionName")?.GetRawConstantValue())
        .OfType<string>()
        .ToList();

    [Fact]
    public void Every_broker_section_has_an_area()
    {
        Assert.True(SectionKeys.Count > 25);
        Assert.All(SectionKeys, key => Assert.NotEqual("Advanced", SettingsMenu.GroupOf(key)));
    }

    [Fact]
    public void Home_mode_shows_fewer_areas_and_the_rest_is_under_Advanced()
    {
        var home = SettingsMenu.KnownKeys.Select(key => SettingsMenu.GroupOf(key, ShipMode.Home, familyOn: true)).Distinct().Order().ToList();

        Assert.Equal(["Advanced", "Apps & connections", "Email & notifications", "People & accounts", "Sign-in & security", "Site"], home);
        // Warnings about the admin groups are never folded away.
        Assert.Equal("Sign-in & security", SettingsMenu.GroupOf("AdminAlerts", ShipMode.Home));
        Assert.Equal("Advanced", SettingsMenu.GuidedSetupGroup(ShipMode.Home));
        Assert.Equal("Maintenance", SettingsMenu.GuidedSetupGroup(ShipMode.CompanyAd));
    }
}
