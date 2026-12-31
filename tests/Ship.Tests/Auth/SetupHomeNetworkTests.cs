using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Ship.Portal.Broker;
using Ship.Portal.DirectLdap;
using Ship.Portal.Hosting;

namespace Ship.Tests.Auth;

/// <summary>Setup without the code from the home network: who counts as on it, and what that opens.</summary>
public class SetupHomeNetworkTests
{
    private const string NasProxy = "172.16.91.1/32";

    /// <summary>The private client SHIP vouches for, for a request from <paramref name="peer"/> through the portal's real forwarded headers rules.</summary>
    private static async Task<string?> PrivateClientAsync(string? trustedProxy, string peer, params (string Name, string Value)[] headers)
    {
        var options = new PortalHostingOptions();
        if (trustedProxy is not null)
        {
            options.TrustedProxyNetworks.Add(trustedProxy);
        }

        var trust = new ProxyTrust(options);
        var forwarded = new ForwardedHeadersOptions();
        options.ConfigureForwardedHeaders(forwarded);
        await using var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        var app = new ApplicationBuilder(services);
        trust.UsePeerCapture(app, NullLogger.Instance);
        app.UseForwardedHeaders(forwarded);
        string? result = null;
        app.Run(context =>
        {
            result = trust.PrivateClient(context)?.ToString();
            return Task.CompletedTask;
        });

        var request = new DefaultHttpContext { RequestServices = services };
        request.Connection.RemoteIpAddress = IPAddress.Parse(peer);
        foreach (var (name, value) in headers)
        {
            request.Request.Headers[name] = value;
        }

        await app.Build()(request);
        return result;
    }

    [Theory]
    // Straight to the portal, with no forwarding headers: a private address counts, an internet one doesn't.
    [InlineData(null, "192.168.1.20", null, "192.168.1.20")]
    [InlineData(null, "10.0.0.7", null, "10.0.0.7")]
    [InlineData(null, "172.31.255.1", null, "172.31.255.1")]
    [InlineData(null, "127.0.0.1", null, "127.0.0.1")]
    [InlineData(null, "::1", null, "::1")]
    [InlineData(null, "fd12:3456::5", null, "fd12:3456::5")]
    [InlineData(null, "fe80::1", null, "fe80::1")]
    [InlineData(null, "169.254.10.1", null, "169.254.10.1")]
    [InlineData(null, "::ffff:192.168.1.20", null, "192.168.1.20")]
    [InlineData(null, "203.0.113.5", null, null)]
    [InlineData(null, "172.32.0.1", null, null)]
    [InlineData(null, "2001:db8::5", null, null)]
    // Proxied while no proxy is trusted explicitly: Docker's proxy makes everyone look private, so the headers decide.
    [InlineData(null, "172.17.0.1", "203.0.113.5", null)]
    [InlineData(null, "172.17.0.1", "192.168.1.20", null)]
    // Jordan's NAS: hairpin NAT through the trusted reverse proxy from home, and an internet visitor through the same proxy.
    [InlineData(NasProxy, "172.16.91.1", "192.168.1.1", "192.168.1.1")]
    [InlineData(NasProxy, "172.16.91.1", "203.0.113.9", null)]
    [InlineData(NasProxy, "172.16.91.1", "203.0.113.9, 192.168.1.1", null)]
    // Forwarding headers from somewhere that isn't the trusted proxy, even a private one.
    [InlineData(NasProxy, "192.168.1.50", "192.168.1.20", null)]
    // A direct visitor while a proxy is trusted still counts.
    [InlineData(NasProxy, "192.168.1.20", null, "192.168.1.20")]
    public async Task Only_a_private_address_SHIP_can_vouch_for_counts_as_home(string? trustedProxy, string peer, string? forwardedFor, string? expected)
    {
        var headers = forwardedFor is null ? Array.Empty<(string, string)>() : [("X-Forwarded-For", forwardedFor)];

        Assert.Equal(expected, await PrivateClientAsync(trustedProxy, peer, headers));
    }

    [Theory]
    // A proxy that doesn't send X-Forwarded-For still gives itself away, and then nothing vouches for the browser.
    [InlineData(null, "192.168.1.50", "Forwarded", "for=192.168.1.20")]
    [InlineData(null, "192.168.1.50", "X-Real-IP", "192.168.1.20")]
    [InlineData(null, "172.17.0.1", "X-Forwarded-Proto", "https")]
    [InlineData(null, "172.17.0.1", "X-Forwarded-Host", "ship.example.com")]
    [InlineData(null, "172.17.0.1", "Via", "1.1 proxy")]
    [InlineData(null, "172.17.0.1", "CF-Connecting-IP", "203.0.113.5")]
    [InlineData(NasProxy, "172.16.91.1", "Forwarded", "for=192.168.1.1")]
    [InlineData(NasProxy, "172.16.91.1", "X-Forwarded-Proto", "https")]
    // Something other than the trusted proxy that passes requests on, without saying for whom.
    [InlineData(NasProxy, "192.168.1.50", "X-Forwarded-Proto", "https")]
    [InlineData(NasProxy, "192.168.1.50", "CF-Connecting-IP", "203.0.113.5")]
    [InlineData(NasProxy, "172.18.0.5", "Via", "1.1 proxy")]
    public async Task Other_proxy_headers_mean_the_code_is_needed(string? trustedProxy, string peer, string header, string value) =>
        Assert.Null(await PrivateClientAsync(trustedProxy, peer, (header, value)));

    [Theory]
    [InlineData("192.168.1.1", "192.168.1.1")]
    [InlineData("203.0.113.9", null)]
    public async Task A_trusted_proxys_X_Real_IP_has_to_name_the_same_browser(string realIp, string? expected) =>
        Assert.Equal(expected, await PrivateClientAsync(NasProxy, "172.16.91.1", ("X-Forwarded-For", "192.168.1.1"), ("X-Forwarded-Proto", "https"), ("X-Real-IP", realIp)));

    [Fact]
    public async Task A_trusted_proxy_that_doesnt_say_who_it_is_for_doesnt_count() =>
        Assert.Null(await PrivateClientAsync(NasProxy, "172.16.91.1"));

    private static (SetupCodeService Setup, DefaultHttpContext Home) Service(SetupCodeRequirement requirement, BrokerTrustStore trust)
    {
        var proxies = new ProxyTrust(new PortalHostingOptions());
        var setup = new SetupCodeService(trust, new FakeTimeProvider(), NullLogger<SetupCodeService>.Instance, proxyTrust: proxies,
            options: new SetupOptions { RequireCode = requirement });
        var home = new DefaultHttpContext();
        home.Connection.RemoteIpAddress = IPAddress.Parse("192.168.1.20");
        home.Features.Set(new ImmediatePeer(IPAddress.Parse("192.168.1.20")));
        home.Request.Host = new HostString("192.168.1.5:8091");
        return (setup, home);
    }

    [Fact]
    public void The_home_network_opens_setup_without_the_code_until_the_code_changes_or_setup_closes()
    {
        using var data = new TempDirectory();
        var trust = new BrokerTrustStore(data.Path);
        var (setup, home) = Service(SetupCodeRequirement.Auto, trust);
        var internet = new DefaultHttpContext();
        internet.Connection.RemoteIpAddress = IPAddress.Parse("203.0.113.5");
        internet.Features.Set(new ImmediatePeer(IPAddress.Parse("203.0.113.5")));

        var unlocked = setup.UnlockFromHomeNetwork(home);

        Assert.True(setup.IsUnlocked(unlocked));
        Assert.True(SetupCodeService.IsHomeNetworkUnlock(unlocked));
        Assert.Null(setup.UnlockFromHomeNetwork(internet));
        Assert.Null(setup.UnlockFromHomeNetwork(null));
        Assert.False(SetupCodeService.IsHomeNetworkUnlock(setup.CurrentGeneration));

        _ = setup.Reopen();
        Assert.False(setup.IsUnlocked(unlocked));

        trust.Trust(new string('a', 64), DateTimeOffset.UtcNow);
        Assert.Null(setup.UnlockFromHomeNetwork(home));
    }

    [Theory]
    [InlineData("192.168.1.5:8091", true)]
    [InlineData("[fd00::5]:8091", true)]
    [InlineData("localhost:8091", true)]
    [InlineData("ship.example.com", true)]
    [InlineData("SHIP.example.com.", true)]
    [InlineData("nas.lan", true)]
    // DNS rebinding: a stranger's name pointed at the portal's LAN address, opened by a browser on the LAN.
    [InlineData("evil.example", false)]
    [InlineData("ship.example.com.evil.example", false)]
    [InlineData("", false)]
    public void The_code_is_only_skipped_for_the_portals_own_names(string host, bool skipped)
    {
        using var data = new TempDirectory();
        var options = new SetupOptions();
        options.TrustedHosts.Add("ship.example.com");
        options.TrustedHosts.Add("nas.lan");
        var setup = new SetupCodeService(new BrokerTrustStore(data.Path), new FakeTimeProvider(), NullLogger<SetupCodeService>.Instance,
            proxyTrust: new ProxyTrust(new PortalHostingOptions()), options: options);
        var home = new DefaultHttpContext();
        home.Connection.RemoteIpAddress = IPAddress.Parse("192.168.1.20");
        home.Features.Set(new ImmediatePeer(IPAddress.Parse("192.168.1.20")));
        home.Request.Host = host.Length == 0 ? default : new HostString(host);

        Assert.Equal(skipped, setup.UnlockFromHomeNetwork(home) is not null);
    }

    [Fact]
    public async Task The_sites_public_name_counts_and_another_name_needs_the_code()
    {
        (string, string)[] settings = [("Ship:Hosting:PublicUrl", "https://ship.example.com")];

        Assert.Contains("You're on the same network as SHIP", await SetupPageAsync("192.168.1.20", null, "ship.example.com", settings), StringComparison.Ordinal);
        Assert.Contains("Setup code", await SetupPageAsync("192.168.1.20", null, "rebound.evil.example", settings), StringComparison.Ordinal);
    }

    [Fact]
    public void Ship_Setup_RequireCode_Always_asks_for_the_code_even_at_home()
    {
        using var data = new TempDirectory();
        var (setup, home) = Service(SetupCodeRequirement.Always, new BrokerTrustStore(data.Path));

        Assert.Null(setup.UnlockFromHomeNetwork(home));
    }

    [Fact]
    public async Task Direct_LDAP_still_needs_the_code_from_the_log()
    {
        using var factory = new PortalFactory();
        var setup = factory.Services.GetRequiredService<DirectLdapSetupService>();
        var codes = factory.Services.GetRequiredService<SetupCodeService>();
        var home = new DefaultHttpContext();
        home.Connection.RemoteIpAddress = IPAddress.Loopback;
        home.Features.Set(new ImmediatePeer(IPAddress.Loopback));
        home.Request.Host = new HostString("localhost");
        var unlocked = codes.UnlockFromHomeNetwork(home);

        var result = await setup.TestAsync(new Ship.Ldap.LdapConnectionSettings { Server = "dc1.example.test", BaseDn = "DC=example,DC=test", BindDn = "CN=svc,DC=example,DC=test" },
            null, unlocked, TestContext.Current.CancellationToken);

        Assert.True(codes.IsUnlocked(unlocked));
        Assert.Equal(DirectLdapSetupService.HomeNetworkRefusal, result.Problem);
    }

    /// <summary>The setup page as a browser at <paramref name="peer"/> sees it, with any forwarding header.</summary>
    private static Task<string> SetupPageAsync(string peer, string? forwardedFor = null, params (string Key, string Value)[] settings) =>
        SetupPageAsync(peer, forwardedFor, null, settings);

    private static async Task<string> SetupPageAsync(string peer, string? forwardedFor, string? host, (string Key, string Value)[] settings, Action<Ship.Portal.Settings.ShipModeStore>? chooseMode = null)
    {
        using var factory = new PortalFactory(settings)
        {
            TestServices = services => services.AddSingleton<IStartupFilter>(new PeerFilter(IPAddress.Parse(peer))),
        };
        using var client = factory.CreateClient();
        chooseMode?.Invoke(factory.Services.GetRequiredService<Ship.Portal.Settings.ShipModeStore>());
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/setup", UriKind.Relative));
        if (forwardedFor is not null)
        {
            request.Headers.Add("X-Forwarded-For", forwardedFor);
        }

        if (host is not null)
        {
            request.Headers.Host = host;
        }

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Choosing_the_built_in_directory_pairs_its_broker_instead_of_asking_for_a_domain_controller()
    {
        var builtIn = await SetupPageAsync("192.168.1.20", null, null, [], modes => modes.Save(new Ship.Portal.Settings.ModeChoice(Ship.Portal.Settings.ShipMode.Home, Ship.Portal.Settings.DirectorySource.BuiltIn)));
        var fullDc = await SetupPageAsync("192.168.1.20", null, null, [], modes => modes.Save(new Ship.Portal.Settings.ModeChoice(Ship.Portal.Settings.ShipMode.Home, Ship.Portal.Settings.DirectorySource.BuiltIn, true)));
        var existing = await SetupPageAsync("192.168.1.20", null, null, [], modes => modes.Save(new Ship.Portal.Settings.ModeChoice(Ship.Portal.Settings.ShipMode.Home)));

        Assert.Contains("Connect SHIP to the directory", builtIn, StringComparison.Ordinal);
        Assert.Contains("You chose the directory for apps", builtIn, StringComparison.Ordinal);
        Assert.Contains("Also let Windows PCs join", builtIn, StringComparison.Ordinal);
        Assert.DoesNotContain("Your domain controller", builtIn, StringComparison.Ordinal);
        // No pairing command until asked for; how to read the first account's password is there from the start.
        Assert.DoesNotContain("ship-broker enroll", builtIn, StringComparison.Ordinal);
        Assert.Contains("/data/secrets/users/", builtIn, StringComparison.Ordinal);
        Assert.Contains("You chose the full domain controller", fullDc, StringComparison.Ordinal);
        Assert.DoesNotContain("Connect SHIP to the directory", existing, StringComparison.Ordinal);
        Assert.Contains("Your domain controller", existing, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_setup_page_skips_the_code_at_home_and_asks_for_it_otherwise()
    {
        var home = await SetupPageAsync("192.168.1.20");
        var internet = await SetupPageAsync("203.0.113.5");
        var proxied = await SetupPageAsync("172.17.0.1", forwardedFor: "192.168.1.20");
        var always = await SetupPageAsync("192.168.1.20", null, ("Ship:Setup:RequireCode", "Always"));
        var nas = await SetupPageAsync("172.16.91.1", "192.168.1.1", ("Ship:Hosting:TrustedProxyNetworks:0", NasProxy));

        Assert.Contains("You're on the same network as SHIP", home, StringComparison.Ordinal);
        Assert.Contains("Install the broker", home, StringComparison.Ordinal);
        Assert.DoesNotContain("Setup code", home, StringComparison.Ordinal);
        // A fresh install starts as Company AD, so nothing about the home view or the built-in directory shows until it's chosen.
        Assert.Contains("Who is SHIP for?", home, StringComparison.Ordinal);
        Assert.DoesNotContain("Set up a built-in directory", home, StringComparison.Ordinal);
        Assert.DoesNotContain("Who is SHIP for?", internet, StringComparison.Ordinal);
        Assert.Contains("You're on the same network as SHIP", nas, StringComparison.Ordinal);
        foreach (var page in new[] { internet, proxied, always })
        {
            Assert.Contains("Setup code", page, StringComparison.Ordinal);
            Assert.DoesNotContain("Install the broker", page, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void A_RequireCode_that_isnt_Auto_or_Always_stops_the_portal_starting()
    {
        using var factory = new PortalFactory(("Ship:Setup:RequireCode", "Sometimes"));

        Assert.ThrowsAny<Exception>(() => factory.Services);
    }

    // Stands in for the socket's peer address, which the test server doesn't set, before anything else sees the request.
    private sealed class PeerFilter(IPAddress peer) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, nextMiddleware) =>
            {
                context.Connection.RemoteIpAddress = peer;
                return nextMiddleware(context);
            });
            next(app);
        };
    }
}
