using Microsoft.AspNetCore.ResponseCompression;

namespace Ship.Portal.Hosting;

/// <summary>
/// Compresses the static files that packages bring (<c>/_content/...</c>, MudBlazor's stylesheet and script) when they're
/// asked for by their fingerprinted names. The build gives those names no precompressed copy (only the plain names get one,
/// and those can't be cached for long), so MudBlazor.min.css went out as 641 KB instead of about 43 KB. Each fingerprinted
/// file is cached by the browser for a year, so this runs about once per browser per release. SHIP's own files already have
/// precompressed copies and keep them: a response that is already compressed is left as it is.
/// </summary>
internal static class PackageAssetCompression
{
    private static readonly PathString PackageFiles = "/_content";

    private static readonly string[] Types = ["text/css", "text/javascript", "application/javascript"];

    public static void AddShipPackageAssetCompression(this IServiceCollection services)
    {
        // Optimal rather than the fastest: each file is compressed about once per browser per release.
        services.Configure<BrotliCompressionProviderOptions>(options => options.Level = System.IO.Compression.CompressionLevel.Optimal);
        services.Configure<GzipCompressionProviderOptions>(options => options.Level = System.IO.Compression.CompressionLevel.Optimal);
        services.AddResponseCompression(options =>
        {
            // Static files only (see UseShipPackageAssetCompression), never a page or an answer with anyone's data.
            options.EnableForHttps = true;
            options.MimeTypes = Types;
            options.Providers.Add<BrotliCompressionProvider>();
            options.Providers.Add<GzipCompressionProvider>();
        });
    }

    public static IApplicationBuilder UseShipPackageAssetCompression(this IApplicationBuilder app) =>
        app.UseWhen(
            context => HttpMethods.IsGet(context.Request.Method) && context.Request.Path.StartsWithSegments(PackageFiles, StringComparison.OrdinalIgnoreCase),
            branch => branch.UseResponseCompression());
}
