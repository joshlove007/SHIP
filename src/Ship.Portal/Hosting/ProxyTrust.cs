using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.HttpOverrides;
using Ship.Core.Network;
using IPNetwork = System.Net.IPNetwork;

namespace Ship.Portal.Hosting;

/// <summary>
/// Which reverse proxies SHIP vouches for when it reports a browser's address to the broker (<c>Admin:AllowedNetworks</c>).
/// Only a <see cref="PortalHostingOptions.TrustedProxyNetworks"/> list set explicitly counts: the default (loopback and every
/// private range) is fine for per-visitor limits, but anything on the LAN could then claim any address in X-Forwarded-For.
/// </summary>
internal sealed partial class ProxyTrust
{
    private const int MaxReportedPeers = 32;

    private readonly IReadOnlyList<IPNetwork> _networks;
    private readonly ConcurrentDictionary<string, bool> _reported = new(StringComparer.Ordinal);

    public ProxyTrust(PortalHostingOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _networks = [.. options.TrustedProxyNetworks.Select(PortalHostingOptions.ParseProxyNetwork)];
    }

    /// <summary>Whether TrustedProxyNetworks was set explicitly; without it SHIP reports no address for admin checks.</summary>
    public bool IsExplicit => _networks.Count > 0;

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var normalized = Normalize(address);
        return _networks.Any(network => network.Contains(normalized) || network.Contains(address));
    }

    /// <summary>
    /// The browser's address for admin checks, or null when SHIP can't vouch for it: no explicit proxy list, no address, an
    /// X-Forwarded-For entry left over, a request from a trusted proxy that didn't say who it was for, or anything the
    /// forwarded headers middleware did that the connection's own peer (<see cref="ImmediatePeer"/>) doesn't account for.
    /// </summary>
    public string? Verify(HttpContext? context)
    {
        if (!IsExplicit || context?.Features.Get<ImmediatePeer>()?.Address is not { } peer ||
            context.Connection.RemoteIpAddress is not { } remote ||
            context.Request.Headers[ForwardedHeadersDefaults.XForwardedForHeaderName].Count > 0)
        {
            return null;
        }

        var client = Normalize(remote);
        if (Contains(peer))
        {
            // Through the proxy: the middleware must have replaced the proxy's address with the browser's.
            return client.Equals(Normalize(peer)) ? null : client.ToString();
        }

        // Straight from the browser: nothing may have been taken from its headers.
        return client.Equals(Normalize(peer)) ? client.ToString() : null;
    }

    /// <summary>
    /// The browser's address when it's a private (home or office) one SHIP can vouch for, for letting setup skip its code:
    /// either the request came straight to the portal (no forwarding header at all) from a private address, or it came through
    /// an explicitly trusted proxy (<see cref="Verify"/>) on behalf of a private address. Null otherwise, including any request
    /// with forwarding headers from somewhere that isn't an explicitly trusted proxy, or a proxied request while no proxy is
    /// trusted explicitly.
    /// </summary>
    public IPAddress? PrivateClient(HttpContext? context)
    {
        if (context?.Features.Get<ImmediatePeer>() is not { } peer || context.Connection.RemoteIpAddress is not { } remote)
        {
            return null;
        }

        IPAddress? client;
        if (!peer.Forwarded)
        {
            // A trusted proxy that doesn't say who it's for could be passing on anyone, from anywhere.
            client = !Contains(peer.Address) && Normalize(remote).Equals(Normalize(peer.Address)) ? Normalize(remote) : null;
        }
        else
        {
            // Only X-Forwarded-For from a trusted proxy is understood; a Forwarded header, or an X-Real-IP naming someone
            // else, could mean another client.
            // And only from a proxy that's trusted: anything else that passed the request on could be passing on anyone.
            var headers = context.Request.Headers;
            client = !Contains(peer.Address) || headers.ContainsKey("Forwarded") || Verify(context) is not { } verified ? null : IPAddress.Parse(verified);
            if (client is not null && headers.TryGetValue("X-Real-IP", out var real) &&
                (real.Count != 1 || NetworkRanges.ParseAddress(real[0]) is not { } named || !named.Equals(client)))
            {
                client = null;
            }
        }

        return client is not null && NetworkRanges.IsPrivate(client) ? client : null;
    }

    // Any sign that something passed the request on: then only an explicitly trusted proxy's X-Forwarded-For can vouch for it.
    private static readonly string[] ProxyHeaders =
    [
        ForwardedHeadersDefaults.XForwardedForHeaderName, ForwardedHeadersDefaults.XForwardedProtoHeaderName, ForwardedHeadersDefaults.XForwardedHostHeaderName,
        "X-Forwarded-Port", "Forwarded", "X-Real-IP", "Via", "CF-Connecting-IP", "True-Client-IP",
    ];

    private static bool IsForwarded(IHeaderDictionary headers) => ProxyHeaders.Any(headers.ContainsKey);

    /// <summary>
    /// Records the connection's own peer before UseForwardedHeaders replaces it, and says once per address (event 7603) when
    /// requests with X-Forwarded-For come from somewhere that isn't an explicitly trusted proxy, so the right address is easy
    /// to find in the container's log.
    /// </summary>
    public IApplicationBuilder UsePeerCapture(IApplicationBuilder app, ILogger logger) => app.Use((context, next) =>
    {
        if (context.Connection.RemoteIpAddress is { } peer)
        {
            context.Features.Set(new ImmediatePeer(peer, IsForwarded(context.Request.Headers)));
            if (context.Request.Headers.ContainsKey(ForwardedHeadersDefaults.XForwardedForHeaderName) && !Contains(peer) &&
                _reported.Count < MaxReportedPeers && _reported.TryAdd(Normalize(peer).ToString(), true))
            {
                LogUntrustedProxy(logger, Normalize(peer).ToString());
            }
        }

        return next(context);
    });

    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    [LoggerMessage(EventId = 7603, Level = LogLevel.Warning,
        Message = "Requests with X-Forwarded-For arrive from {Peer}, which isn't in an explicit Ship__Hosting__TrustedProxyNetworks, so the admin console can't use the address they forward. If that's your reverse proxy, set Ship__Hosting__TrustedProxyNetworks__0 to exactly that address (with /32 for IPv4 or /128 for IPv6).")]
    private static partial void LogUntrustedProxy(ILogger logger, string peer);
}

/// <summary>
/// The connection's own peer address, as it was before forwarded headers were applied, and whether the request arrived with
/// any header a proxy adds (X-Forwarded-For, -Proto, -Host, Forwarded, X-Real-IP, Via and the like), which means something passed it on.
/// </summary>
internal sealed record ImmediatePeer(IPAddress Address, bool Forwarded = false);
