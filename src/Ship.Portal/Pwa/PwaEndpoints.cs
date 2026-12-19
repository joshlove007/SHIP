using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ship.Portal.Components.Layout;
using Ship.Portal.Settings;

namespace Ship.Portal.Pwa;

/// <summary>
/// SHIP as an installable app: the web app manifest and the service worker (<c>Pwa/sw.js</c>, embedded). Both are public,
/// hold nothing about who is asking, and are always checked again by the browser (<c>no-cache</c>), so a new release's
/// worker is found on the next visit. The worker only caches the static shell; see the comments in sw.js.
/// </summary>
internal static class PwaEndpoints
{
    public const string ManifestPath = "/manifest.webmanifest";
    public const string WorkerPath = "/sw.js";
    public const string ManifestContentType = "application/manifest+json; charset=utf-8";
    public const string WorkerContentType = "text/javascript; charset=utf-8";

    /// <summary>The app bar's color, the same in light and dark mode.</summary>
    public const string ThemeColor = "#0f172a";

    private const string VersionPlaceholder = "__SHIP_VERSION__";
    private const string WorkerResource = "Ship.Portal.Pwa.sw.js";

    /// <summary>The manifest link for a page in <paramref name="dark"/> mode (browsers fetch it without cookies).</summary>
    public static string ManifestHref(bool dark) => $"{ManifestPath}?theme={(dark ? ThemePreference.Dark : ThemePreference.Light)}";

    public static void MapShipPwa(this WebApplication app)
    {
        var worker = Encoding.UTF8.GetBytes(LoadWorker().Replace(VersionPlaceholder, Version(app.Environment), StringComparison.Ordinal));

        app.MapGet(ManifestPath, (HttpContext context, BrandingStore branding) =>
        {
            context.Response.Headers.CacheControl = "no-cache";
            var dark = ThemePreference.Parse(context.Request.Query["theme"]) == ThemePreference.Dark;
            return Results.Bytes(Manifest(branding.Current.SiteName, dark), ManifestContentType);
        });

        app.MapGet(WorkerPath, (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-cache";
            return Results.Bytes(worker, WorkerContentType);
        });
    }

    internal static byte[] Manifest(string siteName, bool dark) => JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
    {
        ["id"] = "/",
        ["name"] = siteName,
        ["short_name"] = siteName,
        ["description"] = "Your account: password, profile and sign-in.",
        ["start_url"] = "/",
        ["scope"] = "/",
        ["display"] = "standalone",
        ["theme_color"] = ThemeColor,
        ["background_color"] = dark ? ShipTheme.DarkBackground : ShipTheme.LightBackground,
        ["icons"] = new[]
        {
            Icon("/icons/ship-192.png", 192, "any"),
            Icon("/icons/ship-512.png", 512, "any"),
            Icon("/icons/ship-maskable-512.png", 512, "maskable"),
        },
    });

    private static Dictionary<string, string> Icon(string src, int size, string purpose) => new()
    {
        ["src"] = src,
        ["sizes"] = $"{size}x{size}",
        ["type"] = "image/png",
        ["purpose"] = purpose,
    };

    private static string LoadWorker()
    {
        using var stream = typeof(PwaEndpoints).Assembly.GetManifestResourceStream(WorkerResource)
            ?? throw new InvalidOperationException($"The service worker ({WorkerResource}) isn't embedded in the portal.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    // Changes with the portal's code and with any of its static files, so a release never keeps an older shell cached.
    private static string Version(IWebHostEnvironment environment)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var assembly = typeof(PwaEndpoints).Assembly;
        hash.AppendData(assembly.ManifestModule.ModuleVersionId.ToByteArray());
        hash.AppendData(Encoding.UTF8.GetBytes(assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? string.Empty));
        foreach (var folder in new[] { AppContext.BaseDirectory, environment.ContentRootPath }.Distinct(StringComparer.Ordinal))
        {
            var endpoints = Path.Combine(folder, $"{environment.ApplicationName}.staticwebassets.endpoints.json");
            if (File.Exists(endpoints))
            {
                hash.AppendData(File.ReadAllBytes(endpoints));
                break;
            }
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset())[..16];
    }
}
