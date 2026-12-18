using System.Text.RegularExpressions;

namespace Ship.Portal.Hosting;

/// <summary>
/// Extra host names for SHIP (<see cref="PortalHostingOptions.HostRedirects"/>): a request whose host is one of them is
/// redirected to the same place on <see cref="PortalHostingOptions.PublicUrl"/> every time, for example
/// <c>ad.example.com</c> to <c>https://ship.example.com/admin</c>. Targets only ever come from configuration, never from the
/// request, so this can't be used as an open redirect. The host is the one the request was made for, or the one a trusted
/// reverse proxy forwarded (X-Forwarded-Host is only read from <see cref="PortalHostingOptions.TrustedProxyNetworks"/>).
/// </summary>
internal sealed partial class HostRedirects
{
    /// <summary>Longer query strings are dropped from the redirect rather than carried over.</summary>
    internal const int MaxQueryLength = 2048;

    private readonly Uri _publicUrl;
    private readonly Dictionary<string, string> _paths;

    private HostRedirects(Uri publicUrl, Dictionary<string, string> paths)
    {
        _publicUrl = publicUrl;
        _paths = paths;
    }

    /// <summary>
    /// The redirects configured in <paramref name="options"/>, or null when there are none. Throws at startup when they can't
    /// be used safely, so a mistake never turns into a redirect somewhere unexpected.
    /// </summary>
    internal static HostRedirects? From(PortalHostingOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var publicUrl = string.IsNullOrWhiteSpace(options.PublicUrl) ? null : ParsePublicUrl(options.PublicUrl);
        if (options.HostRedirects.Count == 0)
        {
            return null;
        }

        if (publicUrl is null)
        {
            throw Invalid("HostRedirects needs PublicUrl, the address the extra host names redirect to (for example https://ship.example.com).");
        }

        var paths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in options.HostRedirects)
        {
            var host = NormalizeHost(key);
            if (host is null || !HostName().IsMatch(host))
            {
                throw Invalid($"HostRedirects: '{key}' isn't a host name. Use names like ad.example.com, without a scheme, port or path.");
            }

            if (string.Equals(host, NormalizeHost(publicUrl.IdnHost), StringComparison.Ordinal))
            {
                throw Invalid($"HostRedirects: '{key}' is PublicUrl's own host, which would redirect to itself.");
            }

            var path = value?.Trim() ?? string.Empty;
            if (!LocalPath().IsMatch(path) || path.StartsWith("//", StringComparison.Ordinal) ||
                new Uri(publicUrl, path) is not { } target || !string.Equals(target.GetLeftPart(UriPartial.Authority), publicUrl.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal))
            {
                throw Invalid($"HostRedirects: the path for '{key}' must be a path on PublicUrl starting with /, like /admin (no query string).");
            }

            if (!paths.TryAdd(host, path))
            {
                throw Invalid($"HostRedirects: '{key}' is listed twice.");
            }
        }

        return new HostRedirects(publicUrl, paths);
    }

    /// <summary>Where a request for <paramref name="host"/> goes, or null when the host isn't one of the extra names.</summary>
    internal string? TargetFor(string? host, QueryString query)
    {
        if (NormalizeHost(host) is not { } name || !_paths.TryGetValue(name, out var path))
        {
            return null;
        }

        // The path is always the configured one; the query is kept when it's of a sensible size and plain ASCII (the host never
        // changes, so nothing in it can send the browser elsewhere).
        var target = _publicUrl.GetLeftPart(UriPartial.Authority) + path;
        return query.Value is { Length: > 1 and <= MaxQueryLength } text && text.All(c => c is > ' ' and < '\x7f') ? target + text : target;
    }

    private static Uri ParsePublicUrl(string value)
    {
        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) ||
            uri.PathAndQuery != "/" || !string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.UserInfo))
        {
            throw Invalid($"PublicUrl '{value}' must be an address like https://ship.example.com, without a path.");
        }

        return uri;
    }

    // Host names compare without case, without a trailing dot and without the port.
    private static string? NormalizeHost(string? host)
    {
        var name = host?.Trim().TrimEnd('.').ToLowerInvariant();
        return string.IsNullOrEmpty(name) ? null : name;
    }

    private static InvalidOperationException Invalid(string message) => new($"{PortalHostingOptions.SectionName}:{message}");

    [GeneratedRegex(@"\A(?=.{1,253}\z)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex HostName();

    [GeneratedRegex(@"\A/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,512}\z", RegexOptions.CultureInvariant)]
    private static partial Regex LocalPath();
}

internal static class HostRedirectsMiddleware
{
    /// <summary>
    /// Redirects requests for the extra host names (after UseForwardedHeaders, so a trusted proxy's X-Forwarded-Host counts);
    /// every other host is served as before. The broker channel and the health check are never redirected.
    /// </summary>
    internal static IApplicationBuilder UseShipHostRedirects(this IApplicationBuilder app, PortalHostingOptions options)
    {
        if (HostRedirects.From(options) is not { } redirects)
        {
            return app;
        }

        return app.Use((context, next) =>
        {
            if (Broker.BrokerChannelSetup.IsChannelPath(context.Request.Path) ||
                context.Request.Path.StartsWithSegments(HealthPath, StringComparison.OrdinalIgnoreCase) ||
                redirects.TargetFor(context.Request.Host.Host, context.Request.QueryString) is not { } target)
            {
                return next(context);
            }

            context.Response.Redirect(target, permanent: false);
            return Task.CompletedTask;
        });
    }

    private static readonly PathString HealthPath = new("/healthz");
}
