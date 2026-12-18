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
        var configuration = BrokerPolicy.Parse(new StreamReader(stream).ReadToEnd());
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
    [InlineData("""{ "Recovery": { "NotifyOnReset": null } }""")]
    [InlineData("""{ "Recovery": { "NotifyOnReset": {} } }""")]
    [InlineData("""{ "Recovery": { "UnlockOnReset": [ true ] } }""")]
    public void A_plain_setting_given_null_an_object_or_a_list_is_refused_rather_than_reset(string json)
    {
        var error = Assert.Throws<InvalidOperationException>(() => Bind<RecoveryPolicy>(json, RecoveryPolicy.SectionName));

        Assert.Contains("single value", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_empty_list_is_refused_where_a_text_setting_belongs()
    {
        Assert.Throws<InvalidOperationException>(() => Bind<AdminPolicy>("""{ "Admin": { "Group": [] } }""", AdminPolicy.SectionName));
    }

    [Theory]
    [InlineData("""{ "Profile": null }""")]
    [InlineData("""{ "Profile": [] }""")]
    [InlineData("""{ "Profile": "" }""")]
    public void A_section_that_isnt_an_object_is_refused_rather_than_leaving_the_defaults(string json)
    {
        var error = Assert.Throws<InvalidOperationException>(() => Bind<ProfilePolicy>(json, ProfilePolicy.SectionName));

        Assert.Contains("must be an object", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_empty_section_keeps_the_defaults()
    {
        Assert.True(Bind<ProfilePolicy>("""{ "Profile": {} }""", ProfilePolicy.SectionName).PhotoEnabled);
    }

    [Fact]
    public void A_misspelled_section_name_is_refused()
    {
        var error = Assert.Throws<InvalidOperationException>(() =>
            Bind<ProfilePolicy>("""{ "Profle": { "PhotoEnabled": false } }""", ProfilePolicy.SectionName));

        Assert.Contains("Profle", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("15")]
    [InlineData("\"15\"")]
    [InlineData("\"-00:15:00\"")]
    public void A_duration_must_be_written_as_hours_minutes_and_seconds(string value)
    {
        var json = $$"""{ "Admin": { "Group": "SHIP Admins", "ProtectedActionMaxSignInAge": {{value}} } }""";

        Assert.Throws<InvalidOperationException>(() => Bind<AdminPolicy>(json, AdminPolicy.SectionName));
        Assert.Equal(TimeSpan.FromMinutes(20),
            Bind<AdminPolicy>("""{ "Admin": { "Group": "SHIP Admins", "ProtectedActionMaxSignInAge": "00:20:00" } }""", AdminPolicy.SectionName).ProtectedActionMaxSignInAge);
    }

    public enum Choice
    {
        Safe,
        Unsafe,
    }

    public sealed class ChoicePolicy
    {
        public Choice Mode { get; set; }

        public TimeSpan Age { get; set; } = TimeSpan.FromMinutes(15);
    }

    [Theory]
    [InlineData("\"Safe, Unsafe\"")]
    [InlineData("1")]
    [InlineData("\"99\"")]
    public void A_choice_must_be_one_of_its_names(string value)
    {
        Assert.Throws<InvalidOperationException>(() => Bind<ChoicePolicy>($$"""{ "Choices": { "Mode": {{value}} } }""", "Choices"));
        Assert.Equal(Choice.Unsafe, Bind<ChoicePolicy>("""{ "Choices": { "Mode": "unsafe" } }""", "Choices").Mode);
    }

    [Fact]
    public void A_duration_needs_hours_minutes_and_seconds()
    {
        // "15:00" would otherwise be 15 hours.
        Assert.Throws<InvalidOperationException>(() => Bind<ChoicePolicy>("""{ "Choices": { "Age": "15:00" } }""", "Choices"));
        // .NET reads "24:00:00" as 24 days; one day is written "1.00:00:00".
        Assert.Throws<InvalidOperationException>(() => Bind<ChoicePolicy>("""{ "Choices": { "Age": "24:00:00" } }""", "Choices"));
        Assert.Equal(TimeSpan.FromDays(1.5), Bind<ChoicePolicy>("""{ "Choices": { "Age": "1.12:00:00" } }""", "Choices").Age);
    }

    [Fact]
    public void A_policy_file_that_cant_be_read_makes_every_section_refuse_rather_than_use_the_defaults()
    {
        using var services = new ServiceCollection()
            .AddBrokerPolicy<ProfilePolicy>(BrokerPolicy.Unreadable("Profile:Enabled appears more than once"), ProfilePolicy.SectionName)
            .BuildServiceProvider();

        var error = Assert.Throws<InvalidOperationException>(() => services.GetRequiredService<IOptions<ProfilePolicy>>().Value);
        Assert.Contains("couldn't be read", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_text_of_an_empty_list_is_refused_rather_than_read_as_one()
    {
        Assert.Throws<FormatException>(() => BrokerPolicy.Parse("""{ "Recovery": { "AllowedOus": "[]" } }"""));
    }

    [Fact]
    public void A_misspelled_setting_is_refused_instead_of_leaving_the_default()
    {
        // Ignoring "AllowedOu" would leave AllowedOus empty, which means the whole domain.
        var error = Assert.Throws<InvalidOperationException>(() =>
            Bind<RecoveryPolicy>("""{ "Recovery": { "Enabled": true, "AllowedOu": [ "OU=Staff,DC=example,DC=test" ] } }""", RecoveryPolicy.SectionName));

        Assert.Contains("AllowedOu", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Profile", """{ "Profile": { "BrokerWritable": [] } }""")]
    [InlineData("Admin", """{ "Admin": { "ConsoleEnabled": true } }""")]
    public void A_name_that_only_matches_a_computed_property_is_refused(string section, string json)
    {
        var error = section == "Profile"
            ? Assert.Throws<InvalidOperationException>(() => Bind<ProfilePolicy>(json, ProfilePolicy.SectionName))
            : Assert.Throws<InvalidOperationException>(() => Bind<AdminPolicy>(json, AdminPolicy.SectionName));

        Assert.Contains("isn't a setting", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Policy_json_that_repeats_a_setting_is_refused()
    {
        Assert.Throws<FormatException>(() => BrokerPolicy.Parse("""{ "Recovery": { "Enabled": false, "enabled": true } }"""));
    }

    [Fact]
    public void The_complete_example_in_broker_md_is_accepted_and_names_every_section()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        var markdown = File.ReadAllText(Path.Combine(directory.FullName, "docs", "broker.md"));
        var start = markdown.IndexOf("```json", markdown.IndexOf("Here is a complete example", StringComparison.Ordinal), StringComparison.Ordinal) + "```json".Length;
        var example = BrokerPolicy.Parse(markdown[start..markdown.IndexOf("```", start, StringComparison.Ordinal)]);
        using var services = new ServiceCollection().AddShipBrokerCore(example).BuildServiceProvider();

        foreach (var section in services.GetServices<BrokerPolicySection>())
        {
            Assert.True(example.GetSection(section.SectionName).Exists(), $"{section.SectionName} is missing from the example.");
            var optionsType = typeof(IOptions<>).MakeGenericType(section.PolicyType);
            var options = services.GetRequiredService(optionsType);
            Assert.NotNull(optionsType.GetProperty("Value")!.GetValue(options));
        }
    }

    [Theory]
    [InlineData("""{ "Recovery": { "AllowedOus": [ null ] } }""")]
    [InlineData("""{ "Recovery": { "AllowedOus": null } }""")]
    [InlineData("""{ "Recovery": { "AllowedOus": {} } }""")]
    [InlineData("""{ "Recovery": { "AllowedOus": "" } }""")]
    [InlineData("""{ "Recovery": { "AllowedOus": [ "OU=Staff,DC=example,DC=test", [] ] } }""")]
    [InlineData("""{ "Recovery": { "AllowedOus": [ {} ] } }""")]
    [InlineData("""{ "Recovery": { "AllowedOus": [ " " ] } }""")]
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