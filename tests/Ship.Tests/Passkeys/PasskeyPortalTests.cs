using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests.Passkeys;

/// <summary>The passkey card on the portal's own My profile page.</summary>
public sealed class PasskeyPortalTests
{
    [Fact]
    public async Task My_profile_in_SHIPs_own_window_offers_adding_a_passkey()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?>
        {
            ["Passkeys:Enabled"] = "true",
            ["Passkeys:SiteAddress"] = "https://id.example.com",
        });
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = Guid.NewGuid() });
        using var browser = portal.CreateBrowser();
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, "/me");

        var profile = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.Contains("Add a passkey", profile, StringComparison.Ordinal);
        Assert.DoesNotContain("Open in SHIP", profile, StringComparison.Ordinal);
    }
}
