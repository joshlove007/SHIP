using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Ship.Broker.Core.PushChannels;
using Ship.Core.AppTiles;

namespace Ship.Portal.AppTiles;

/// <summary>How long and how much the site icon fetcher may take. Tests make them smaller.</summary>
internal sealed record FaviconLimits
{
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>For the whole fetch: the page, redirects and every icon tried.</summary>
    public TimeSpan TotalTimeout { get; init; } = TimeSpan.FromSeconds(15);

    public int MaxPageBytes { get; init; } = 512 * 1024;

    public int MaxIconBytes { get; init; } = AppIconImage.MaxBytes;

    public int MaxRedirects { get; init; } = 3;

    /// <summary>Icons tried at most (those the page names, then <c>/favicon.ico</c>).</summary>
    public int MaxCandidates { get; init; } = 4;
}

/// <summary>A site's icon, or why there isn't one.</summary>
internal sealed record FaviconResult(byte[]? Icon, string? Problem);

/// <summary>
/// Fetches a site's own icon once, when an admin asks for it in Settings, so tiles never load anything from elsewhere. The
/// portal runs inside the home network, so this must never become a way to reach what's inside it: https only (plain http
/// only to a home address, and only when <c>AppTiles:AllowPrivateNetwork</c> is on), every address a name resolves to is
/// checked when connecting (loopback, link-local such as cloud metadata, and reserved addresses never; private ones only when
/// allowed), redirects are followed by hand and checked the same way, no proxy or cookies, and strict limits on time, size,
/// redirects and attempts. Two fetches at most run at once across the portal.
/// </summary>
internal sealed partial class FaviconFetcher : IDisposable
{
    private static readonly HttpRequestOptionsKey<bool> AllowPrivateNetwork = new("Ship.AppIcons.AllowPrivateNetwork");

    // One connection pool per permission: a pooled connection skips the address check made when connecting, so one opened
    // to a private address while that was allowed must never serve a fetch made after it was turned off.
    private readonly HttpMessageInvoker _publicOnly;
    private readonly HttpMessageInvoker _privateAllowed;
    private readonly FaviconLimits _limits;
    private readonly SemaphoreSlim _slots = new(2);

    public FaviconFetcher()
        : this((Func<bool, HttpMessageHandler>?)null, new FaviconLimits())
    {
    }

    /// <summary>For tests: one pretend network for every fetch.</summary>
    internal FaviconFetcher(HttpMessageHandler handler, FaviconLimits limits)
        : this(_ => handler, limits)
    {
    }

    /// <param name="handlers">
    /// Replaces the network for tests, given whether private addresses are allowed; null uses SHIP's own checked connections.
    /// </param>
    internal FaviconFetcher(Func<bool, HttpMessageHandler>? handlers, FaviconLimits limits)
    {
        _limits = limits;
        _publicOnly = new HttpMessageInvoker(handlers?.Invoke(false) ?? CreateHandler(limits), disposeHandler: true);
        _privateAllowed = new HttpMessageInvoker(handlers?.Invoke(true) ?? CreateHandler(limits), disposeHandler: true);
    }

    public void Dispose()
    {
        _publicOnly.Dispose();
        _privateAllowed.Dispose();
        _slots.Dispose();
    }

    internal static SocketsHttpHandler CreateHandler(FaviconLimits limits) => new()
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = limits.ConnectTimeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(1),
        MaxResponseHeadersLength = 32,
        ConnectCallback = ConnectAsync,
    };

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var request = context.InitialRequestMessage;
        var allowPrivate = request.Options.TryGetValue(AllowPrivateNetwork, out var allowed) && allowed;
        var usable = await AllowedAddressesAsync(context.DnsEndPoint.Host, allowPrivate, request.RequestUri?.Scheme == Uri.UriSchemeHttps, cancellationToken);
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(usable, context.DnsEndPoint.Port, cancellationToken);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Every address <paramref name="host"/> resolves to that SHIP may connect to; refuses when there's none.</summary>
    internal static async Task<IPAddress[]> AllowedAddressesAsync(string host, bool allowPrivateNetwork, bool https, CancellationToken cancellationToken)
    {
        var addresses = IPAddress.TryParse(host.Trim('[', ']'), out var literal) ? [literal] : await Dns.GetHostAddressesAsync(host, cancellationToken);
        var usable = addresses.Where(address => IsAllowed(address, allowPrivateNetwork, https)).ToArray();
        return usable.Length > 0
            ? usable
            : throw new FaviconRefusedException("SHIP doesn't fetch from that address (loopback, link-local, reserved, or a private network that isn't allowed).");
    }

    /// <summary>The site's icon: the ones its page names (largest kinds first), then <c>/favicon.ico</c>; the first that checks out.</summary>
    public async Task<FaviconResult> FetchAsync(string siteUrl, bool allowPrivateNetwork, CancellationToken cancellationToken)
    {
        if (AppTileUrl.Parse(siteUrl) is not { } site)
        {
            return new FaviconResult(null, "Enter the app's address first.");
        }

        if (AddressProblem(site, allowPrivateNetwork) is { } refused)
        {
            return new FaviconResult(null, refused);
        }

        if (!await _slots.WaitAsync(0, cancellationToken))
        {
            return new FaviconResult(null, "SHIP is already fetching icons. Try again in a moment.");
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_limits.TotalTimeout);
            try
            {
                return await FetchIconAsync(site, allowPrivateNetwork, timeout.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                var seconds = (int)Math.Ceiling(_limits.TotalTimeout.TotalSeconds);
                return new FaviconResult(null, $"The site took longer than {seconds} {(seconds == 1 ? "second" : "seconds")} to answer.");
            }
        }
        finally
        {
            _slots.Release();
        }
    }

    private async Task<FaviconResult> FetchIconAsync(Uri site, bool allowPrivateNetwork, CancellationToken cancellationToken)
    {
        var candidates = new List<Uri>();
        var page = await GetAsync(site, allowPrivateNetwork, _limits.MaxPageBytes, "text/html", cancellationToken);
        var origin = page.FinalUri ?? site;
        if (page.Body is { } html && page.Problem is null)
        {
            candidates.AddRange(IconLinks(Encoding.UTF8.GetString(html), origin));
        }

        candidates.Add(new Uri(origin, "/favicon.ico"));
        // When the page itself failed, that says most about why there's no icon.
        var problem = page.Problem;
        foreach (var candidate in candidates.DistinctBy(uri => uri.AbsoluteUri).Take(_limits.MaxCandidates))
        {
            var icon = await GetAsync(candidate, allowPrivateNetwork, _limits.MaxIconBytes, "image/*", cancellationToken);
            if (icon.Body is not { } bytes)
            {
                problem ??= icon.Problem;
                continue;
            }

            var (content, _, imageProblem) = AppIconImage.Check(bytes);
            if (content is not null)
            {
                return new FaviconResult(content, null);
            }

            problem ??= imageProblem;
        }

        return new FaviconResult(null, problem ?? "The site has no icon SHIP can use. Upload one or pick a built-in icon.");
    }

    private sealed record Fetched(byte[]? Body, Uri? FinalUri, string? Problem);

    // One GET, redirects followed by hand (each one checked like the first), at most `limit` bytes read.
    private async Task<Fetched> GetAsync(Uri uri, bool allowPrivateNetwork, int limit, string accept, CancellationToken cancellationToken)
    {
        var current = uri;
        for (var redirects = 0; ; redirects++)
        {
            if (AddressProblem(current, allowPrivateNetwork) is { } refused)
            {
                return new Fetched(null, null, refused);
            }

            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Options.Set(AllowPrivateNetwork, allowPrivateNetwork);
            request.Headers.Accept.ParseAdd(accept);
            request.Headers.UserAgent.ParseAdd("SHIP-app-icons/1.0");
            HttpResponseMessage response;
            try
            {
                response = await (allowPrivateNetwork ? _privateAllowed : _publicOnly).SendAsync(request, cancellationToken);
            }
            catch (HttpRequestException ex) when (FindRefusal(ex) is { } refusal)
            {
                return new Fetched(null, null, refusal.Message);
            }
            catch (HttpRequestException)
            {
                return new Fetched(null, null, "The site couldn't be reached.");
            }

            using (response)
            {
                if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } location)
                {
                    if (redirects >= _limits.MaxRedirects)
                    {
                        return new Fetched(null, null, "The site redirects too many times.");
                    }

                    current = location.IsAbsoluteUri ? location : new Uri(current, location);
                    continue;
                }

                if (!response.IsSuccessStatusCode)
                {
                    return new Fetched(null, current, $"The site answered {(int)response.StatusCode}.");
                }

                if (response.Content.Headers.ContentLength > limit)
                {
                    return new Fetched(null, current, $"The icon is too large. It can be at most {limit / 1024} KB.");
                }

                var body = await ReadAtMostAsync(response.Content, limit, cancellationToken);
                return body is null
                    ? new Fetched(null, current, $"The icon is too large. It can be at most {limit / 1024} KB.")
                    : new Fetched(body, current, null);
            }
        }
    }

    private static async Task<byte[]?> ReadAtMostAsync(HttpContent content, int limit, CancellationToken cancellationToken)
    {
        try
        {
            await using var stream = await content.ReadAsStreamAsync(cancellationToken);
            var buffer = new byte[(long)limit + 1];
            var read = 0;
            while (read < buffer.Length)
            {
                var count = await stream.ReadAsync(buffer.AsMemory(read), cancellationToken);
                if (count == 0)
                {
                    return buffer[..read];
                }

                read += count;
            }

            return null;
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException)
        {
            // Cut off part way: nothing usable.
            return [];
        }
    }

    /// <summary>Why SHIP won't fetch from this address before even connecting (its name is checked again when connecting), or null.</summary>
    internal static string? AddressProblem(Uri uri, bool allowPrivateNetwork)
    {
        if (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
        {
            return "SHIP only fetches icons over https.";
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return "SHIP doesn't fetch from an address with a user name in it.";
        }

        var https = uri.Scheme == Uri.UriSchemeHttps;
        if (!https && !(allowPrivateNetwork && AppTileUrl.IsHomeAddress(uri)))
        {
            return "SHIP only fetches icons over https (plain http only on the home network, when that's allowed).";
        }

        var host = uri.IdnHost.Trim('[', ']');
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return "SHIP doesn't fetch from that address (loopback, link-local, reserved, or a private network that isn't allowed).";
        }

        return IPAddress.TryParse(host, out var literal) && !IsAllowed(literal, allowPrivateNetwork, https)
            ? "SHIP doesn't fetch from that address (loopback, link-local, reserved, or a private network that isn't allowed)."
            : null;
    }

    // Cloud metadata services that sit on addresses which otherwise count as private (the link-local ones, such as
    // 169.254.169.254, are refused anyway): never, whatever the setting, also as the IPv4 address inside a NAT64 or 6to4 one.
    private static readonly IPAddress[] MetadataAddresses = [IPAddress.Parse("fd00:ec2::254"), IPAddress.Parse("100.100.100.200")];

    private static bool IsAllowed(IPAddress address, bool allowPrivateNetwork, bool https) =>
        !IsMetadata(address) && PushServerAddress.IsAllowed(address, allowPrivateNetwork, https);

    private static bool IsMetadata(IPAddress address)
    {
        address = Ship.Core.Network.NetworkRanges.Normalize(address);
        if (MetadataAddresses.Contains(address))
        {
            return true;
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }

        // The same forms the shared classifier unwraps: NAT64 (64:ff9b::/96) and 6to4 (2002::/16).
        var bytes = address.GetAddressBytes();
        var embedded = bytes is [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, ..] ? bytes[12..16]
            : bytes is [0x20, 0x02, ..] ? bytes[2..6]
            : null;
        return embedded is not null && MetadataAddresses.Contains(new IPAddress(embedded));
    }

    // Icons the page names, the kinds most likely to be large and sharp first. Only http(s) links count.
    internal static IEnumerable<Uri> IconLinks(string html, Uri page)
    {
        var found = new List<(int Rank, Uri Uri)>();
        MatchCollection links;
        try
        {
            links = LinkTag().Matches(html);
            _ = links.Count;
        }
        catch (RegexMatchTimeoutException)
        {
            return [];
        }

        foreach (Match link in links.Take(200))
        {
            var tag = link.Value;
            if (Attribute(tag, "rel") is not { } rel || Attribute(tag, "href") is not { Length: > 0 and <= AppTileUrl.MaxLength } href)
            {
                continue;
            }

            var words = rel.ToLowerInvariant().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var rank = words.Contains("apple-touch-icon") || words.Contains("apple-touch-icon-precomposed") ? 0
                : words.Contains("icon") && !words.Contains("mask-icon") ? 1
                : -1;
            if (rank >= 0 && Uri.TryCreate(page, WebUtility.HtmlDecode(href), out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
            {
                found.Add((rank, uri));
            }
        }

        return found.OrderBy(entry => entry.Rank).Select(entry => entry.Uri);
    }

    private static string? Attribute(string tag, string name)
    {
        foreach (Match match in TagAttribute().Matches(tag))
        {
            if (string.Equals(match.Groups["name"].Value, name, StringComparison.OrdinalIgnoreCase))
            {
                return match.Groups["value"].Value;
            }
        }

        return null;
    }

    private static FaviconRefusedException? FindRefusal(Exception? exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current is FaviconRefusedException refused)
            {
                return refused;
            }
        }

        return null;
    }

    [GeneratedRegex(@"<link\b[^>]{0,2000}>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex LinkTag();

    [GeneratedRegex(@"(?<name>[a-zA-Z-]+)\s*=\s*(?:""(?<value>[^""]*)""|'(?<value>[^']*)'|(?<value>[^\s""'>]+))", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex TagAttribute();
}

/// <summary>A connection SHIP refused to make, because of where the address points.</summary>
internal sealed class FaviconRefusedException(string message) : IOException(message);
