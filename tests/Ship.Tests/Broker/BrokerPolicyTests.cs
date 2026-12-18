using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Recovery;

namespace Ship.Tests.Broker;

public class BrokerPolicyTests
{
    private static TPolicy Bind<TPolicy>(string json, string sectionName)
        where TPolicy : class
    {
        using var stream = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(json));
        var configuration = new ConfigurationBuilder().AddJsonStream(stream).Build();
        using var services = new ServiceCollection().AddBrokerPolicy<TPolicy>(configuration, sectionName).BuildServiceProvider();
        return services.GetRequiredService<IOptions<TPolicy>>().Value;
    }

    [Fact]
    public void Lists_in_policy_json_replace_the_defaults_and_an_empty_list_means_none()
    {
        var policy = Bind<ProfilePolicy>(
            """{ "Profile": { "EditableAttributes": [], "BrokerWritableAttributes": [ "jpegPhoto" ], "PhotoEnabled": false } }""",
            ProfilePolicy.SectionName);

        Assert.Empty(policy.Editable);
        Assert.Equal(["jpegPhoto"], policy.BrokerWritable);
        Assert.False(policy.PhotoEnabled);
    }

    [Fact]
    public void Settings_that_are_left_out_keep_their_defaults()
    {
        var profile = Bind<ProfilePolicy>("""{ "Profile": { "PhotoEnabled": false } }""", ProfilePolicy.SectionName);
        var recovery = Bind<RecoveryPolicy>("""{ "Recovery": { "AllowedOus": [ "OU=Staff,DC=example,DC=test" ] } }""", RecoveryPolicy.SectionName);
        var admin = Bind<AdminPolicy>("""{ "Admin": { "ProtectedActionMaxSignInAge": "00:05:00" } }""", AdminPolicy.SectionName);

        Assert.Equal(new ProfilePolicy().EditableAttributes, profile.EditableAttributes);
        Assert.Equal(["OU=Staff,DC=example,DC=test"], recovery.AllowedOus);
        Assert.True(recovery.UnlockOnReset);
        Assert.Equal(TimeSpan.FromMinutes(5), admin.ProtectedActionMaxSignInAge);
        Assert.True(admin.AllowProtectedAccounts);
    }

    [Fact]
    public void A_single_value_where_a_list_belongs_is_refused_rather_than_guessed_at()
    {
        // A DN contains commas, so splitting a string could silently widen or narrow who may use recovery.
        var error = Assert.Throws<InvalidOperationException>(() =>
            Bind<RecoveryPolicy>("""{ "Recovery": { "AllowedOus": "OU=Staff,DC=example,DC=test" } }""", RecoveryPolicy.SectionName));

        Assert.Contains("Recovery:AllowedOus", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Lists_of_groups_of_settings_replace_the_default_too_at_any_depth()
    {
        var configured = Bind<TestProfilesPolicy>(
            """{ "TestProfiles": { "Profiles": [ { "Name": "Staff", "Groups": [ "Staff" ] } ], "Limits": { "Tags": [] } } }""",
            TestProfilesPolicy.SectionName);
        var emptied = Bind<TestProfilesPolicy>("""{ "TestProfiles": { "Profiles": [] } }""", TestProfilesPolicy.SectionName);
        var untouched = Bind<TestProfilesPolicy>("""{ "TestProfiles": { "Limits": { "PerHour": 7 } } }""", TestProfilesPolicy.SectionName);

        var profile = Assert.Single(configured.Profiles);
        Assert.Equal("Staff", profile.Name);
        Assert.Equal(["Staff"], profile.Groups);
        Assert.Empty(configured.Limits.Tags);
        Assert.Empty(emptied.Profiles);
        Assert.Equal("Default", Assert.Single(untouched.Profiles).Name);
        Assert.Equal(["a"], untouched.Limits.Tags);
        Assert.Throws<InvalidOperationException>(() => Bind<TestProfilesPolicy>("""{ "TestProfiles": { "Profiles": "Staff" } }""", TestProfilesPolicy.SectionName));
    }

    [Fact]
    public void Options_monitors_see_a_new_policy_as_soon_as_it_applies()
    {
        var file = new Ship.Broker.Core.Settings.InMemoryPolicyFile("""{ "Profile": { "PhotoEnabled": false } }""");
        var document = new Ship.Broker.Core.Settings.BrokerPolicyDocument(file);
        using var services = new ServiceCollection().AddBrokerPolicy<ProfilePolicy>(document.Configuration, ProfilePolicy.SectionName).BuildServiceProvider();
        var monitor = services.GetRequiredService<IOptionsMonitor<ProfilePolicy>>();
        Assert.False(monitor.CurrentValue.PhotoEnabled);

        document.Apply(System.Text.Json.Nodes.JsonNode.Parse("""{ "Profile": { "PhotoEnabled": true, "EditableAttributes": [] } }""")!.AsObject(), null);

        Assert.True(monitor.CurrentValue.PhotoEnabled);
        Assert.Empty(monitor.CurrentValue.EditableAttributes);
    }

    [Theory]
    [InlineData("""{ "Recovery": { "AllowedOus": [ null ] } }""")]
    [InlineData("""{ "Recovery": { "AllowedOus": null } }""")]
    [InlineData("""{ "Recovery": { "AllowedOus": {} } }""")]
    [InlineData("""{ "Recovery": { "AllowedOus": [ "OU=Staff,DC=example,DC=test", { "Name": "x" } ] } }""")]
    public void A_null_or_an_object_inside_a_list_is_refused_rather_than_dropped(string json)
    {
        // Dropping it would leave [] for AllowedOus, which means "the whole domain".
        var error = Assert.Throws<InvalidOperationException>(() => Bind<RecoveryPolicy>(json, RecoveryPolicy.SectionName));

        Assert.Contains("Recovery:AllowedOus", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{ "TestProfiles": { "Profiles": [ { "Name": "Staff" }, null ] } }""")]
    [InlineData("""{ "TestProfiles": { "Profiles": [ { "Name": "Staff" }, "Family" ] } }""")]
    [InlineData("""{ "TestProfiles": { "Profiles": [ { "Name": "Staff", "Groups": [ "Staff", null ] } ] } }""")]
    [InlineData("""{ "TestProfiles": { "Profiles": null } }""")]
    [InlineData("""{ "TestProfiles": { "Profiles": {} } }""")]
    public void A_null_or_a_plain_value_inside_a_list_of_groups_is_refused_rather_than_dropped(string json)
    {
        var error = Assert.Throws<InvalidOperationException>(() => Bind<TestProfilesPolicy>(json, TestProfilesPolicy.SectionName));

        Assert.Contains("TestProfiles:Profiles", error.Message, StringComparison.Ordinal);
    }
}