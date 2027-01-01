using System.Net;
using System.Security.Claims;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Settings;
using Ship.Core.Dock;
using Ship.Portal.Components.Layout;
using Ship.Portal.Embedding;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;
using Xunit;

namespace Ship.Tests.Dock;

/// <summary>welcome.host.tab (Dock §9.1, A28): checked as sent, only from an admin, only a path on the paired host's origin.</summary>
public class HostTabsTests
{
    private const string Home = "https://home.example.com";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    private static string Policy(string? tab = null) => $$"""
        { "Admin": { "Group": "SHIP Admins" },
          "Dock": { "Hosts": [ { "Origin": "{{Home}}", "Capabilities": [ "theme" ]{{(tab is null ? string.Empty : $", \"Tab\": \"{tab}\"")}} } ] } }
        """;

    private static async Task<PortalWithBroker> StartAsync(InMemoryPolicyFile file)
    {
        var portal = await PortalWithBroker.StartAsync(policyFile: file);
        await portal.Factory.Services.GetRequiredService<DockHosts>().RefreshNowAsync();
        return portal;
    }

    private static async Task<ClaimsPrincipal> SignedInAsync(IServiceScope scope, string account)
    {
        var result = await scope.ServiceProvider.GetRequiredService<Ship.Portal.Broker.BrokerClient>()
            .SignInWithPasswordAsync(account, FakeDirectory.Password, TestBroker.PortalSession, Ct);
        var signIn = result.Value ?? throw new InvalidOperationException($"{account} couldn't sign in: {result.ErrorCode}");
        return new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(Ship.Portal.Auth.ShipClaims.Ticket, signIn.Ticket),
            new Claim(Ship.Portal.Auth.ShipClaims.PortalSession, TestBroker.PortalSession),
            new Claim(ClaimTypes.Name, account),
        ], "test"));
    }

    [Theory]
    [InlineData("/tab/Home", "/tab/Home")]
    [InlineData("/#Home", null)]
    [InlineData("#Home", null)]
    [InlineData("//evil.example/tab", null)]
    [InlineData("/%2fevil.example", null)]
    [InlineData("/tab/<b>x</b>", null)]
    [InlineData("/tab/%0a", null)]
    [InlineData("", null)]
    public async Task Only_a_valid_tab_as_sent_is_kept_and_only_for_a_paired_host(string sent, string? kept)
    {
        await using var portal = await StartAsync(new InMemoryPolicyFile(Policy()));
        var tabs = portal.Factory.Services.GetRequiredService<HostTabs>();

        Assert.Equal(kept, tabs.Remember(Home, sent));
        Assert.Equal(kept, tabs.Find(Home));
        Assert.Null(tabs.Remember("https://other.example.com", "/tab/Home"));
    }

    [Fact]
    public async Task Unpairing_forgets_the_tab()
    {
        var file = new InMemoryPolicyFile(Policy());
        await using var portal = await StartAsync(file);
        var tabs = portal.Factory.Services.GetRequiredService<HostTabs>();
        tabs.Remember(Home, "/tab/Home");
        using var scope = portal.Factory.Services.CreateScope();

        Assert.True((await scope.ServiceProvider.GetRequiredService<DockPairing>().UnpairAsync(await SignedInAsync(scope, "jordan.langley"), Home, Ct)).Saved);

        Assert.Null(tabs.Find(Home));
        file.Edit(Policy());
        await portal.Factory.Services.GetRequiredService<DockHosts>().RefreshNowAsync();
        Assert.Null(tabs.Find(Home));
    }

    [Theory]
    [InlineData(null, "/tab/Ship2", true, "/tab/Ship2")]
    [InlineData("/tab/Mine", "/tab/Ship2", false, "/tab/Mine")]
    [InlineData(null, DockTab.Default, false, null)]
    [InlineData(null, "/tab/%2e%2e/admin", false, null)]
    public async Task An_admins_welcome_saves_the_tab_only_while_the_default_is_stored(string? stored, string welcomed, bool saved, string? after)
    {
        var file = new InMemoryPolicyFile(Policy(stored));
        await using var portal = await StartAsync(file);
        using var scope = portal.Factory.Services.CreateScope();

        var result = await scope.ServiceProvider.GetRequiredService<WelcomeTab>().TakeAsync(await SignedInAsync(scope, "jordan.langley"), Home, welcomed, Ct);

        Assert.Equal(saved, result);
        Assert.Equal(after, (string?)JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]![0]!["Tab"]);
    }

    [Fact]
    public async Task In_a_frame_the_welcome_tab_is_saved_with_no_click_pass_and_no_new_step_up()
    {
        var file = new InMemoryPolicyFile(Policy(null));
        await using var portal = await StartAsync(file);
        using var scope = portal.Factory.Services.CreateScope();
        var user = await SignedInAsync(scope, "jordan.langley");
        // The sign-in's step-up goes on a save of the portals first, so none is left.
        var settings = scope.ServiceProvider.GetRequiredService<Ship.Portal.Broker.SettingsClient>();
        var section = (await settings.GetAsync(user, "Dock", Ct)).Value!.Details.Single(detail => detail.Key == "Dock");
        var hosts = section.Fields.Single(field => field.Key == "Hosts").Value!.Value;
        var values = System.Text.Json.JsonSerializer.SerializeToElement(new Dictionary<string, object> { ["Hosts"] = hosts });
        Assert.Null((await settings.UpdateAsync(user, "Dock", section.Version, values, [], Ct)).ErrorCode);
        section = (await settings.GetAsync(user, "Dock", Ct)).Value!.Details.Single(detail => detail.Key == "Dock");
        Assert.Equal(Ship.Channel.AdminErrorCodes.ReauthenticationRequired, (await settings.UpdateAsync(user, "Dock", section.Version, values, [], Ct)).ErrorCode);
        var guard = scope.ServiceProvider.GetRequiredService<Ship.Portal.Embedding.FrameGuard>();
        guard.Start(framed: true);

        bool result;
        using (guard.Enter())
        {
            result = await scope.ServiceProvider.GetRequiredService<WelcomeTab>().TakeAsync(user, Home, "/tab/Ship2", Ct);
        }

        Assert.True(result);
        Assert.Equal("/tab/Ship2", (string?)JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]![0]!["Tab"]);
    }

    [Fact]
    public async Task Someone_who_isnt_an_admin_leaves_the_stored_tab_alone_and_isnt_remembered()
    {
        // Jordan isn't in this admin group, so isn't an admin here.
        var file = new InMemoryPolicyFile(Policy().Replace("SHIP Admins", "Other Admins", StringComparison.Ordinal));
        await using var portal = await StartAsync(file);
        using var scope = portal.Factory.Services.CreateScope();
        var user = await SignedInAsync(scope, "jordan.langley");
        var admin = scope.ServiceProvider.GetRequiredService<Ship.Portal.Broker.AdminClient>();
        Assert.False((await admin.GetCapabilitiesAsync(user, Ct)).Value?.IsAdmin ?? true);

        var result = await scope.ServiceProvider.GetRequiredService<WelcomeTab>().TakeAsync(user, Home, "/tab/Ship2", Ct);

        Assert.False(result);
        Assert.Null((string?)JsonNode.Parse(file.Read()!)!["Dock"]!["Hosts"]![0]!["Tab"]);
        Assert.Null(portal.Factory.Services.GetRequiredService<HostTabs>().Find(Home));
    }

    [Fact]
    public async Task The_approval_page_shows_a_welcome_tab_only_as_escaped_text_next_to_its_origin()
    {
        await using var portal = await StartAsync(new InMemoryPolicyFile(Policy()));
        portal.Factory.Services.GetRequiredService<HostTabs>().Remember(Home, "/tab/a&b'c");
        using var browser = await DockPortalTests.SignInAsync(portal);

        var html = await browser.GetStringAsync(new Uri(DockPortalTests.PairingQuery(origin: Home, returnUri: Home + "/admin/tabs/dock-return"), UriKind.Relative), Ct);

        Assert.DoesNotContain("/tab/a&b'c", html, StringComparison.Ordinal);
        Assert.Contains("value=\"/tab/a&amp;b&#x27;c\"", html, StringComparison.Ordinal);
        Assert.Contains(Home + "/tab/a&amp;b&#x27;c", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(typeof(FramedBar))]
    [InlineData(typeof(SurfaceBridge))]
    public void Both_bridges_take_the_host_and_its_tab_as_frame_js_sends_them(Type bridge)
    {
        // Blazor's dispatcher refuses a call whose argument count doesn't match, and frame.js always sends two.
        var method = bridge.GetMethod("HostWelcomed")!;
        Assert.NotNull(method.GetCustomAttributes(typeof(Microsoft.JSInterop.JSInvokableAttribute), false).SingleOrDefault());
        Assert.Equal([typeof(string), typeof(string)], method.GetParameters().Select(parameter => parameter.ParameterType));
    }
}
