using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Settings;
using Ship.Core.Dock;
using Ship.Portal.Embedding;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;
using Xunit;

namespace Ship.Tests.Dock;

/// <summary>welcome.host.tab (Dock §9.1): normalized, checked, only a path on the paired host's own origin.</summary>
public class HostTabsTests
{
    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("/tab/Home", "/tab/Home")]
    [InlineData(" /#Home ", "/tab/Home")]
    [InlineData("#Home", "/tab/Home")]
    [InlineData("//evil.example/tab", null)]
    [InlineData("https://evil.example/tab", null)]
    [InlineData("/tab/Home?x=1", null)]
    [InlineData("/tab/Home#x", null)]
    [InlineData("\\\\evil.example", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void A_welcome_tab_is_kept_only_when_it_is_a_valid_path(string? sent, string? kept)
    {
        var tabs = new HostTabs();

        Assert.Equal(kept, tabs.Remember("https://home.example.com", sent));
        Assert.Equal(kept, tabs.Find("https://home.example.com"));
    }

    [Fact]
    public void An_invalid_tab_never_replaces_the_last_valid_one_and_hosts_are_kept_apart()
    {
        var tabs = new HostTabs();
        tabs.Remember("https://home.example.com", "/tab/Home");

        tabs.Remember("https://home.example.com", "//evil.example");

        Assert.Equal("/tab/Home", tabs.Find("https://home.example.com"));
        Assert.Null(tabs.Find("https://other.example.com"));
    }

    [Theory]
    [InlineData(null, "/tab/Ship2", true, "/tab/Ship2")]
    [InlineData("/tab/Mine", "/tab/Ship2", false, "/tab/Mine")]
    [InlineData(null, DockTab.Default, false, null)]
    public async Task The_welcome_tab_is_saved_only_while_the_admin_left_the_default(string? stored, string welcomed, bool saved, string? after)
    {
        var tab = stored is null ? string.Empty : $", \"Tab\": \"{stored}\"";
        var file = new InMemoryPolicyFile($$"""
            { "Admin": { "Group": "SHIP Admins" },
              "Dock": { "Hosts": [ { "Origin": "https://home.example.com", "Capabilities": [ "theme" ]{{tab}} } ] } }
            """);
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var scope = portal.Factory.Services.CreateScope();
        var user = await DockPortalTests.SignedInUserAsync(portal, scope);

        var result = await scope.ServiceProvider.GetRequiredService<DockPairing>().AdoptWelcomeTabAsync(user, "https://home.example.com", welcomed, Ct);

        Assert.Equal(saved, result);
        var host = JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]![0]!;
        Assert.Equal(after, (string?)host["Tab"]);
    }
}
