using System.Net;
using System.Text.Json;
using Ship.Portal.Hosting;

namespace Ship.Tests.Hosting;

public class PwaTests
{
    [Theory]
    [InlineData("dark", "#0b1220")]
    [InlineData("light", "#f6f8fb")]
    [InlineData("anything-else", "#f6f8fb")]
    public async Task The_manifest_is_served_as_a_manifest_and_follows_the_theme(string theme, string background)
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri($"/manifest.webmanifest?theme={theme}", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/manifest+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no-cache", response.Headers.CacheControl?.ToString());
        using var manifest = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var root = manifest.RootElement;
        Assert.Equal("SHIP", root.GetProperty("name").GetString());
        Assert.Equal("/", root.GetProperty("start_url").GetString());
        Assert.Equal("standalone", root.GetProperty("display").GetString());
        Assert.Equal("#0f172a", root.GetProperty("theme_color").GetString());
        Assert.Equal(background, root.GetProperty("background_color").GetString());
        var icons = root.GetProperty("icons").EnumerateArray().Select(icon => (icon.GetProperty("sizes").GetString(), icon.GetProperty("purpose").GetString())).ToList();
        Assert.Contains(("192x192", "any"), icons);
        Assert.Contains(("512x512", "any"), icons);
        Assert.Contains(("512x512", "maskable"), icons);
    }

    [Fact]
    public async Task The_service_worker_is_served_uncached_with_this_releases_version()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri("/sw.js", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/javascript", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no-cache", response.Headers.CacheControl?.ToString());
        var worker = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain("__SHIP_VERSION__", worker, StringComparison.Ordinal);
        Assert.Matches("const VERSION = '[0-9a-f]{16}';", worker);
        // The worker's own CSP: SHIP's scripts only.
        Assert.Contains("worker-src 'self'", Assert.Single(response.Headers.GetValues("Content-Security-Policy")), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/offline.html", "text/html")]
    [InlineData("/icons/ship-192.png", "image/png")]
    [InlineData("/icons/ship-512.png", "image/png")]
    [InlineData("/icons/ship-maskable-512.png", "image/png")]
    public async Task The_offline_page_and_the_icons_are_there(string path, string type)
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(type, response.Content.Headers.ContentType?.MediaType);
        if (type == "text/html")
        {
            Assert.Contains("SHIP needs a connection", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task As_published_the_fingerprinted_shell_is_immutable_so_the_worker_keeps_it_and_plain_names_are_not()
    {
        // The caching a published app gets (a build's own output serves everything no-cache).
        using var factory = new PortalFactory(("EnableStaticAssetsDevelopmentCaching", "true"));
        using var client = factory.CreateClient();

        var page = await client.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken);
        var fingerprinted = System.Text.RegularExpressions.Regex.Match(page, "href=\"(app\\.[a-z0-9]+\\.css)\"").Groups[1].Value;
        Assert.NotEmpty(fingerprinted);
        using var immutable = await client.GetAsync(new Uri("/" + fingerprinted, UriKind.Relative), TestContext.Current.CancellationToken);
        using var plain = await client.GetAsync(new Uri("/app.css", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Contains("immutable", immutable.Headers.CacheControl?.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("immutable", plain.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pages_link_the_manifest_for_their_theme()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/signin", UriKind.Relative));
        request.Headers.Add("Cookie", "ship-theme=dark");

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        var page = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Contains("<link rel=\"manifest\" href=\"/manifest.webmanifest?theme=dark\" />", page, StringComparison.Ordinal);
        Assert.Contains("<meta name=\"theme-color\" content=\"#0f172a\" />", page, StringComparison.Ordinal);
    }

    [Fact]
    public void The_policy_allows_only_ship_s_own_workers_and_manifest_and_nothing_else_changed()
    {
        Assert.Equal(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; " +
            "connect-src 'self'; worker-src 'self'; manifest-src 'self'; form-action 'self'; base-uri 'self'; object-src 'none'; " +
            "frame-ancestors 'self'",
            SecurityHeaders.BuildContentSecurityPolicy([]));
    }
}
