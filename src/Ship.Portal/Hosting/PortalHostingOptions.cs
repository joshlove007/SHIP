using System.Net;
using Ship.Core.Network;

namespace Ship.Portal.Hosting;

public sealed class PortalHostingOptions
{
    public const string SectionName = "Ship:Hosting";

    /// <summary>
    /// Origins allowed to show SHIP in a frame, for example an Organizr tab: <c>https://homepage.example.com</c>.
    /// Empty means SHIP can only be framed by itself.
    /// </summary>
    public IList<string> FrameAncestors { get; } = [];

    /// <summary>
    /// Which pages those origins (and the home portals connected in Settings) may show: <c>All</c> (the default) or
    /// <c>SelfService</c>, which keeps the admin console, the helpdesk, Settings and the setup wizard top-level only.
    /// </summary>
    public Embedding.FrameScope FrameScope { get; set; } = Embedding.FrameScope.All;

    /// <summary>
    /// Networks whose X-Forwarded-For / X-Forwarded-Proto headers are trusted (the reverse proxy).
    /// Defaults to loopback and the private ranges Docker and home networks use.
    /// </summary>
    public IList<string> TrustedProxyNetworks { get; } = [];

    /// <summary>
    /// SHIP's canonical address, for example <c>https://ship.example.com</c>, which <see cref="HostRedirects"/> send people to.
    /// Only needed with host redirects.
    /// </summary>
    public string? PublicUrl { get; set; }

    /// <summary>
    /// Extra host names that point at SHIP (each a reverse proxy rule to the same container), each with the path on
    /// <see cref="PublicUrl"/> to send it to: <c>ad.example.com</c> to <c>/admin</c>, <c>passwordreset.example.com</c> to <c>/</c>.
    /// Requests for any other host are served as usual.
    /// </summary>
    public IDictionary<string, string> HostRedirects { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Every cookie SHIP sets is Secure when the request came in over https (as a trusted proxy's X-Forwarded-Proto says),
    /// and also whenever it's for <see cref="PublicUrl"/>'s host when that's https, so TLS ending at the reverse proxy can't
    /// leave them off. Plain http to another address (the LAN IP while the proxy is down) keeps working. At least SameSite=Lax.
    /// Secure ones that hold the session or a sign-in step also get the <c>__Host-</c> prefix (<see cref="HostCookies"/>).
    /// </summary>
    internal Microsoft.AspNetCore.Builder.CookiePolicyOptions GetCookiePolicy() => new()
    {
        Secure = Microsoft.AspNetCore.Http.CookieSecurePolicy.SameAsRequest,
        MinimumSameSitePolicy = Microsoft.AspNetCore.Http.SameSiteMode.Lax,
        OnAppendCookie = cookie => cookie.CookieName = HostCookies.Apply(cookie.CookieName, cookie.CookieOptions, UsesSecureCookies(cookie.Context)),
        OnDeleteCookie = cookie => cookie.CookieName = HostCookies.Apply(cookie.CookieName, cookie.CookieOptions, UsesSecureCookies(cookie.Context)),
    };

    /// <summary>Whether this request's cookies are Secure: it came in over https, or it's for an https PublicUrl's host.</summary>
    internal bool UsesSecureCookies(Microsoft.AspNetCore.Http.HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Request.IsHttps ||
            (Uri.TryCreate(PublicUrl, UriKind.Absolute, out var url) && url.Scheme == Uri.UriSchemeHttps &&
             string.Equals(context.Request.Host.Host, url.Host, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Plain HTTP port for the website, behind the reverse proxy.</summary>
    public int HttpPort { get; set; } = 8080;

    /// <summary>
    /// Address to listen on, for example <c>0.0.0.0</c> or <c>127.0.0.1</c>. Empty means: every interface inside a container
    /// (the official .NET images set DOTNET_RUNNING_IN_CONTAINER), loopback only everywhere else, so development and tests
    /// never open the machine to the network.
    /// </summary>
    public string? ListenAddress { get; set; }

    /// <summary>The configured or default address; null means every interface (IPv4 and IPv6, falling back to IPv4 only).</summary>
    internal IPAddress? GetListenAddress() =>
        !string.IsNullOrWhiteSpace(ListenAddress)
            ? NetworkRanges.ParseAddress(ListenAddress) ?? throw new InvalidOperationException(
                $"'{ListenAddress}' in {SectionName}:ListenAddress must be a plain IPv4 or IPv6 address, like 0.0.0.0 or 127.0.0.1.")
        : string.Equals(Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase) ? null
        : IPAddress.Loopback;

    /// <summary>Where SHIP keeps its state. <c>/config</c> in the container image.</summary>
    public string? DataPath { get; set; }

    internal string GetDataPath(string contentRoot) =>
        string.IsNullOrWhiteSpace(DataPath) ? Path.Combine(contentRoot, "App_Data") : DataPath;

    internal static readonly string[] DefaultTrustedProxyNetworks =
    [
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ];

    internal IEnumerable<IPNetwork> GetTrustedProxyNetworks() =>
        (TrustedProxyNetworks.Count > 0 ? TrustedProxyNetworks : DefaultTrustedProxyNetworks).Select(ParseProxyNetwork).ToList();

    /// <summary>
    /// A proxy network read strictly (<see cref="NetworkRanges"/>): a zero-padded octet or shorthand would otherwise trust a
    /// different address than the one written, so it stops the portal starting instead.
    /// </summary>
    internal static IPNetwork ParseProxyNetwork(string value) =>
        NetworkRanges.Parse(value) ?? throw new InvalidOperationException(
            $"'{value}' in {SectionName}:TrustedProxyNetworks must be an address range like 172.17.0.1/32 or 192.168.1.0/24 (plain decimal, starting at the range's first address), or a single address.");

    /// <summary>
    /// Trusts X-Forwarded-For, -Proto and -Host from the proxy networks only. Behind a TLS-terminating reverse proxy (for
    /// example the Synology login portal) the app has to trust X-Forwarded-Proto so redirects and cookies use https.
    /// </summary>
    internal void ConfigureForwardedHeaders(Microsoft.AspNetCore.Builder.ForwardedHeadersOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.ForwardedHeaders = Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedFor |
                                   Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedProto |
                                   Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedHost;
        options.KnownIPNetworks.Clear();
        options.KnownProxies.Clear();
        foreach (var network in GetTrustedProxyNetworks())
        {
            options.KnownIPNetworks.Add(network);
        }
    }
}
