using System.Text.Json;

namespace Ship.Tests.LinuxBroker;

/// <summary>
/// The setup text for SHIP Directory's two network profiles (docs/directory/setup-profiles.json), which a setup page shows. Pinned
/// here so a page that reads it can rely on its shape, and so it keeps to the plain wording the rest of SHIP uses.
/// </summary>
public sealed class DirectorySetupProfilesTests
{
    private static JsonElement Read()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return JsonElement.Parse(File.ReadAllText(Path.Combine(directory.FullName, "docs", "directory", "setup-profiles.json")));
    }

    private static IEnumerable<string> Strings(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => [element.GetString()!],
        JsonValueKind.Array => element.EnumerateArray().SelectMany(Strings),
        JsonValueKind.Object => element.EnumerateObject().SelectMany(property => Strings(property.Value)),
        _ => [],
    };

    [Fact]
    public void There_are_two_profiles_and_exactly_the_directory_for_apps_is_the_default()
    {
        var root = Read();

        Assert.Equal(1, root.GetProperty("schemaVersion").GetInt32());
        var profiles = root.GetProperty("profiles").EnumerateArray().ToList();
        Assert.Equal(["apps", "dc"], profiles.Select(profile => profile.GetProperty("id").GetString()));
        Assert.Equal(["apps"], profiles.Where(profile => profile.GetProperty("default").GetBoolean()).Select(profile => profile.GetProperty("id").GetString()));
        Assert.Equal("Directory for apps", profiles[0].GetProperty("title").GetString());
        Assert.Equal("Full domain controller", profiles[1].GetProperty("title").GetString());
    }

    [Fact]
    public void Every_profile_says_what_it_adds_what_it_costs_and_that_you_can_switch_later()
    {
        foreach (var profile in Read().GetProperty("profiles").EnumerateArray())
        {
            var id = profile.GetProperty("id").GetString();
            Assert.False(string.IsNullOrWhiteSpace(profile.GetProperty("summary").GetString()), id);
            Assert.NotEmpty(profile.GetProperty("adds").EnumerateArray());
            Assert.NotEmpty(profile.GetProperty("costs").EnumerateArray());
            Assert.Contains("switch", profile.GetProperty("switchLater").GetString(), StringComparison.OrdinalIgnoreCase);
            Assert.EndsWith(".yaml", profile.GetProperty("composeFile").GetString(), StringComparison.Ordinal);
            Assert.StartsWith("SD_", profile.GetProperty("environment").EnumerateObject().Single().Name, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_default_needs_nothing_and_the_full_controller_asks_for_an_address_a_network_a_router_and_an_interface()
    {
        var profiles = Read().GetProperty("profiles").EnumerateArray().ToList();

        Assert.Empty(profiles[0].GetProperty("needs").EnumerateArray());
        Assert.Equal("bridge", profiles[0].GetProperty("network").GetString());
        Assert.Equal(["389/tcp", "636/tcp"], profiles[0].GetProperty("ports").EnumerateArray().Select(port => port.GetString()));

        Assert.Equal("macvlan", profiles[1].GetProperty("network").GetString());
        var needs = profiles[1].GetProperty("needs").EnumerateArray().ToList();
        Assert.Equal(["SD_IP", "SD_SUBNET", "SD_GATEWAY", "SD_PARENT"], needs.Select(need => need.GetProperty("env").GetString()));
        Assert.All(needs, need =>
        {
            Assert.False(string.IsNullOrWhiteSpace(need.GetProperty("label").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(need.GetProperty("hint").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(need.GetProperty("example").GetString()));
        });
        Assert.Contains(profiles[1].GetProperty("ports").EnumerateArray(), port => port.GetString() == "53/udp");
        Assert.NotEmpty(profiles[1].GetProperty("hostShim").GetProperty("steps").EnumerateArray());
    }

    [Fact]
    public void The_pairing_command_takes_the_token_where_the_page_puts_it()
    {
        var pairing = Read().GetProperty("pairing");

        Assert.Equal("docker exec ship-directory ship-broker enroll {token}", pairing.GetProperty("command").GetString());
        Assert.Equal("ship-directory", pairing.GetProperty("containerName").GetString());
    }

    [Fact]
    public void The_text_is_plain_with_no_em_dashes_and_no_markup()
    {
        foreach (var text in Strings(Read()))
        {
            Assert.DoesNotContain('—', text);
            Assert.DoesNotContain("**", text, StringComparison.Ordinal);
            Assert.DoesNotContain("<b>", text, StringComparison.Ordinal);
        }
    }
}
