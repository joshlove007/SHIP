using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Portal.Auth;
using Ship.Portal.Hosting;

namespace Ship.Tests.Auth;

public class ClientAddressTests
{
    [Fact]
    public void The_address_seen_when_the_circuit_connected_is_kept_after_the_request_is_gone()
    {
        var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };
        accessor.HttpContext.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.10");
        var address = new ClientAddress(accessor, new ProxyTrust(new PortalHostingOptions()));

        address.Capture();
        accessor.HttpContext = null;

        Assert.Equal("192.0.2.10", address.Value);
    }

    [Fact]
    public void A_reconnect_is_announced_so_pages_can_ask_again()
    {
        var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };
        var address = new ClientAddress(accessor, new ProxyTrust(new PortalHostingOptions()));
        var reconnects = 0;
        address.Reconnected += () => reconnects++;

        address.Capture();
        address.Capture();

        Assert.Equal(1, reconnects);
    }

    [Fact]
    public void A_reconnect_without_a_request_to_read_forgets_the_address_the_last_connection_had()
    {
        var options = new PortalHostingOptions();
        options.TrustedProxyNetworks.Add("172.17.0.1/32");
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("192.168.1.20");
        context.Features.Set(new ImmediatePeer(IPAddress.Parse("192.168.1.20")));
        var accessor = new HttpContextAccessor { HttpContext = context };
        var address = new ClientAddress(accessor, new ProxyTrust(options));

        address.Capture();
        Assert.Equal("192.168.1.20", address.Verified);
        accessor.HttpContext = null;
        address.Capture();

        Assert.Null(address.Verified);
    }

    [Fact]
    public void The_home_network_address_for_DC_discovery_is_the_one_of_the_latest_connection()
    {
        static HttpContext Request(string peer)
        {
            var context = new DefaultHttpContext();
            context.Connection.RemoteIpAddress = IPAddress.Parse(peer);
            context.Features.Set(new ImmediatePeer(IPAddress.Parse(peer)));
            return context;
        }

        var accessor = new HttpContextAccessor { HttpContext = Request("192.168.0.20") };
        var address = new ClientAddress(accessor, new ProxyTrust(new PortalHostingOptions()));
        Assert.Equal("192.168.0.20", address.PrivateClient);

        address.Capture();
        accessor.HttpContext = null;
        Assert.Equal("192.168.0.20", address.PrivateClient);

        // The circuit reconnects from the internet: its old home network is no longer the browser's.
        accessor.HttpContext = Request("203.0.113.5");
        address.Capture();
        accessor.HttpContext = null;
        Assert.Null(address.PrivateClient);

        // And from a connection that can't be read at all.
        address.Capture();
        Assert.Null(address.PrivateClient);
    }

    /// <summary>What the admin checks get for a request from <paramref name="peer"/>, through the portal's real forwarded headers rules.</summary>
    private static async Task<(string? Verified, string? Seen)> VerifyAsync(string? trustedProxy, string peer, string? forwardedFor = null)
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
        (string?, string?) result = default;
        app.Run(context =>
        {
            result = (new ClientAddress(new HttpContextAccessor { HttpContext = context }, trust).Verified, context.Connection.RemoteIpAddress?.ToString());
            return Task.CompletedTask;
        });

        var request = new DefaultHttpContext { RequestServices = services };
        request.Connection.RemoteIpAddress = IPAddress.Parse(peer);
        if (forwardedFor is not null)
        {
            request.Request.Headers["X-Forwarded-For"] = forwardedFor;
        }

        await app.Build()(request);
        return result;
    }

    [Fact]
    public async Task Without_an_explicit_proxy_list_no_address_counts_even_one_the_default_rules_accept()
    {
        // The default trusts every private range, so this LAN host's X-Forwarded-For is applied for rate limits...
        var spoofed = await VerifyAsync(trustedProxy: null, peer: "192.168.1.50", forwardedFor: "10.0.0.7");
        var direct = await VerifyAsync(trustedProxy: null, peer: "192.168.1.20");

        Assert.Equal("10.0.0.7", spoofed.Seen);
        // ...but never for the admin console.
        Assert.Null(spoofed.Verified);
        Assert.Null(direct.Verified);
    }

    [Theory]
    [InlineData("172.17.0.1", "203.0.113.5", "203.0.113.5")]
    [InlineData("172.17.0.1", "198.51.100.1, 203.0.113.5", null)]
    [InlineData("172.17.0.1", null, null)]
    [InlineData("192.168.1.50", "10.0.0.7", null)]
    [InlineData("192.168.1.20", null, "192.168.1.20")]
    [InlineData("::ffff:192.168.1.20", null, "192.168.1.20")]
    public async Task With_an_explicit_proxy_only_what_that_proxy_forwards_or_a_direct_peer_counts(string peer, string? forwardedFor, string? expected)
    {
        var (verified, _) = await VerifyAsync(trustedProxy: "172.17.0.1/32", peer, forwardedFor);

        Assert.Equal(expected, verified);
    }

    [Fact]
    public void A_request_that_skipped_the_peer_capture_has_no_address_for_admin_checks()
    {
        var options = new PortalHostingOptions();
        options.TrustedProxyNetworks.Add("172.17.0.1/32");
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("192.168.1.20");

        Assert.Null(new ProxyTrust(options).Verify(context));
    }

    [Theory]
    [InlineData("192.168.010.1/32")]
    [InlineData("10.1/8")]
    [InlineData("172.17.0.1/16")]
    [InlineData("fe80::1%3/128")]
    public void Proxy_networks_that_could_mean_another_address_stop_the_portal_starting(string network)
    {
        var options = new PortalHostingOptions();
        options.TrustedProxyNetworks.Add(network);

        Assert.Throws<InvalidOperationException>(() => new ProxyTrust(options));
        Assert.Throws<InvalidOperationException>(() => options.GetTrustedProxyNetworks());
    }
}