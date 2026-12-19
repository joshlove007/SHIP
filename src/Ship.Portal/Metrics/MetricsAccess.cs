using System.Security.Cryptography;
using System.Text;
using Ship.Core.Network;
using Ship.Portal.Hosting;
using IPNetwork = System.Net.IPNetwork;

namespace Ship.Portal.Metrics;

internal enum MetricsDecision
{
    Allowed,

    /// <summary>No token, or the wrong one: 401.</summary>
    Unauthorized,

    /// <summary>Not from an allowed network, or through a proxy: 403.</summary>
    Forbidden,
}

/// <summary>
/// Who may read <c>/metrics</c>, decided once at startup from <see cref="MetricsOptions"/>. With a token, every request must
/// carry it; with networks, every request must come straight from one of them (never through a reverse proxy, which could
/// be passing on anyone). With both, both. With neither, or a token file that can't be used, the endpoint stays off.
/// </summary>
internal sealed partial class MetricsAccess
{
    public const int MinTokenLength = 16;
    public const int MaxTokenLength = 4096;

    private readonly byte[]? _tokenHash;
    private readonly IReadOnlyList<IPNetwork> _networks;

    private MetricsAccess(bool isOn, string description, byte[]? tokenHash, IReadOnlyList<IPNetwork> networks)
    {
        IsOn = isOn;
        Description = description;
        _tokenHash = tokenHash;
        _networks = networks;
    }

    /// <summary>Whether <c>/metrics</c> is served.</summary>
    public bool IsOn { get; }

    /// <summary>How it's protected, or why it's off.</summary>
    public string Description { get; }

    public static MetricsAccess Off(string reason) => new(false, reason, null, []);

    /// <param name="defaultTokenFile">The Docker secret looked for when no token file is set (tests point it elsewhere).</param>
    public static MetricsAccess Create(MetricsOptions options, ILogger logger, string defaultTokenFile = MetricsOptions.DefaultTokenFile)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);
        if (!options.Enabled)
        {
            return Off("turned off");
        }

        var networks = new List<IPNetwork>();
        foreach (var range in options.AllowedNetworks)
        {
            if (NetworkRanges.Parse(range) is not { } network)
            {
                return Refuse(logger, $"'{range}' in {MetricsOptions.SectionName}:AllowedNetworks isn't an address range like 10.0.0.5/32 or 172.18.0.0/16");
            }

            networks.Add(network);
        }

        byte[]? tokenHash = null;
        var explicitFile = !string.IsNullOrWhiteSpace(options.TokenFile);
        var file = explicitFile ? options.TokenFile! : defaultTokenFile;
        if (explicitFile || File.Exists(file))
        {
            string text;
            try
            {
                text = File.ReadAllText(file).Trim();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                return Refuse(logger, $"the token file {file} can't be read ({ex.GetType().Name})");
            }

            if (!IsUsableToken(text))
            {
                return Refuse(logger, $"the token in {file} must be {MinTokenLength} to {MaxTokenLength} characters of letters, digits and -._~+/=");
            }

            tokenHash = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        }

        if (tokenHash is null && networks.Count == 0)
        {
            return Refuse(logger, $"it needs a bearer token ({MetricsOptions.SectionName}:TokenFile or the Docker secret ship_metrics_token) or {MetricsOptions.SectionName}:AllowedNetworks");
        }

        var description = (tokenHash, networks.Count) switch
        {
            (not null, > 0) => $"a bearer token and {networks.Count} allowed networks",
            (not null, _) => "a bearer token",
            _ => $"{networks.Count} allowed networks",
        };
        LogServed(logger, description);
        return new MetricsAccess(true, description, tokenHash, networks);
    }

    public MetricsDecision Check(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!IsOn)
        {
            return MetricsDecision.Forbidden;
        }

        if (_tokenHash is not null && !HasToken(context.Request.Headers.Authorization))
        {
            return MetricsDecision.Unauthorized;
        }

        if (_networks.Count > 0)
        {
            // The connection's own peer, before any forwarded header was applied, and only when nothing passed the request on.
            if (context.Features.Get<ImmediatePeer>() is not { Forwarded: false, Address: var peer } || PassedOn(context.Request.Headers))
            {
                return MetricsDecision.Forbidden;
            }

            var address = peer.IsIPv4MappedToIPv6 ? peer.MapToIPv4() : peer;
            if (!_networks.Any(network => network.Contains(address)))
            {
                return MetricsDecision.Forbidden;
            }
        }

        return MetricsDecision.Allowed;
    }

    // Any header a proxy adds, beyond the ones peer capture knows: every X-Forwarded-* (Prefix, Server, Port...), the
    // X-Original-* the forwarded headers middleware leaves behind, and the client address headers proxies and CDNs use.
    private static bool PassedOn(IHeaderDictionary headers) =>
        headers.Keys.Any(name =>
            name.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase) || name.StartsWith("X-Original-", StringComparison.OrdinalIgnoreCase) ||
            ProxyHeaders.Contains(name));

    private static readonly HashSet<string> ProxyHeaders = new(
        ["Forwarded", "Via", "X-Real-IP", "X-Client-IP", "X-Cluster-Client-IP", "Client-IP", "True-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP"],
        StringComparer.OrdinalIgnoreCase);

    internal static bool IsUsableToken(string token) =>
        token.Length is >= MinTokenLength and <= MaxTokenLength &&
        token.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~' or '+' or '/' or '=');

    private bool HasToken(Microsoft.Extensions.Primitives.StringValues header)
    {
        const string Scheme = "Bearer ";
        if (header.Count != 1 || header[0] is not { } value || !value.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var given = SHA256.HashData(Encoding.UTF8.GetBytes(value[Scheme.Length..].Trim()));
        return CryptographicOperations.FixedTimeEquals(given, _tokenHash);
    }

    private static MetricsAccess Refuse(ILogger logger, string reason)
    {
        LogStaysOff(logger, reason);
        return Off(reason);
    }

    [LoggerMessage(EventId = 8310, Level = LogLevel.Information, Message = "Metrics are served at /metrics, protected by {Protection}.")]
    private static partial void LogServed(ILogger logger, string protection);

    [LoggerMessage(EventId = 8311, Level = LogLevel.Error, Message = "Metrics are turned on but /metrics stays off: {Reason}.")]
    private static partial void LogStaysOff(ILogger logger, string reason);
}
