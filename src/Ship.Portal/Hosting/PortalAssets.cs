using System.Collections.Concurrent;
using Microsoft.AspNetCore.StaticAssets;

namespace Ship.Portal.Hosting;

/// <summary>
/// A static file's address for pages written outside Razor, as <c>@Assets[...]</c> gives it in components: under the path base,
/// and fingerprinted (so a new build is never served from a cache) when the build mapped it so.
/// </summary>
internal static class PortalAssets
{
    private static readonly ConcurrentDictionary<string, string> Fingerprinted = new(StringComparer.Ordinal);

    public static string Url(HttpContext context, string path) =>
        context.Request.PathBase + "/" + Fingerprinted.GetOrAdd(path, static (path, services) => Find(services, path), context.RequestServices);

    private static string Find(IServiceProvider services, string path)
    {
        foreach (var source in services.GetServices<EndpointDataSource>())
        {
            foreach (var endpoint in source.Endpoints)
            {
                if (endpoint.Metadata.GetMetadata<StaticAssetDescriptor>() is { } asset &&
                    !string.Equals(asset.Route, path, StringComparison.Ordinal) &&
                    asset.Properties.Any(property => property.Name == "label" && property.Value == path) &&
                    asset.Properties.Any(property => property.Name == "fingerprint"))
                {
                    return asset.Route;
                }
            }
        }

        return path;
    }
}
