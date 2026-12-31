using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Ship.Core.AppTiles;
using Ship.Portal.AppTiles;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class AppTilesPortalTests
{
    private static readonly Dictionary<string, string?> TilesPolicy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["AppTiles:Tiles:0:Name"] = "Jellyfin",
        ["AppTiles:Tiles:0:Url"] = "https://jellyfin.example.com",
        ["AppTiles:Tiles:0:Description"] = "Movies and TV",
        ["AppTiles:Tiles:0:Category"] = "Media",
        ["AppTiles:Tiles:1:Name"] = "Grown-ups only",
        ["AppTiles:Tiles:1:Url"] = "https://router.example.com",
        ["AppTiles:Tiles:1:Groups:0"] = "Parents",
    };

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static byte[] Svg(string body) => Encoding.UTF8.GetBytes($"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">{body}</svg>");

    private static string Sanitized(string body) => Encoding.UTF8.GetString(SvgSanitizer.Sanitize(Svg(body)) ?? throw new InvalidOperationException("refused"));

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal, string username = "jordan.langley")
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, username, FakeDirectory.Password)).Dispose();
        return browser;
    }

    [Fact]
    public async Task Home_shows_the_users_tiles_by_category_opening_in_a_new_tab()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: TilesPolicy);
        using var browser = await SignInAsync(portal);

        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), Ct);

        Assert.Contains("Your apps", home, StringComparison.Ordinal);
        Assert.Contains(">Media</h3>", home, StringComparison.Ordinal);
        Assert.Contains("href=\"https://jellyfin.example.com/\" target=\"_blank\" rel=\"noopener noreferrer\"", home, StringComparison.Ordinal);
        Assert.Contains("Movies and TV", home, StringComparison.Ordinal);
        Assert.DoesNotContain("Grown-ups only", home, StringComparison.Ordinal);
        Assert.DoesNotContain("router.example.com", home, StringComparison.Ordinal);

        portal.Directory.GroupMembers["Parents"] = [FakeDirectory.Jordan.Sid];
        using var again = await SignInAsync(portal);
        Assert.Contains("Grown-ups only", await again.GetStringAsync(new Uri("/", UriKind.Relative), Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_stored_icon_whose_file_is_gone_shows_the_first_letter()
    {
        var png = TestPng.Gradient(16, (0, 0, 0), (255, 255, 255));
        var kept = $"{Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(png))}.png";
        var gone = $"{new string('a', 64)}.png";
        var policy = new Dictionary<string, string?>(TilesPolicy)
        {
            ["AppTiles:Tiles:0:Icon"] = kept,
            ["AppTiles:Tiles:2:Name"] = "Photos",
            ["AppTiles:Tiles:2:Url"] = "https://photos.example.com",
            ["AppTiles:Tiles:2:Icon"] = gone,
        };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        Assert.Equal(kept, portal.Factory.Services.GetRequiredService<AppIconStore>().Save(png).Id);
        using var browser = await SignInAsync(portal);

        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), Ct);

        Assert.Contains($"src=\"{AppIconEndpoints.IconPath(kept)}\"", home, StringComparison.Ordinal);
        Assert.DoesNotContain(gone, home, StringComparison.Ordinal);
        Assert.Contains("<span class=\"ship-app-icon-letter\" aria-hidden=\"true\">P</span>", home, StringComparison.Ordinal);
    }

    [Fact]
    public void Svg_icons_keep_their_drawing_and_lose_everything_that_could_run_or_load()
    {
        var clean = Sanitized(
            "<script>alert(1)</script>" +
            "<style>circle{fill:url(https://evil.example/x)}</style>" +
            "<foreignObject><div xmlns=\"http://www.w3.org/1999/xhtml\">hi</div></foreignObject>" +
            "<a href=\"javascript:alert(1)\"><rect width=\"5\" height=\"5\"/></a>" +
            "<image href=\"https://evil.example/track.png\"/>" +
            "<animate attributeName=\"href\" to=\"javascript:alert(1)\"/>" +
            "<defs><linearGradient id=\"g\"><stop offset=\"0\" stop-color=\"#fff\"/></linearGradient></defs>" +
            "<circle cx=\"12\" cy=\"12\" r=\"10\" fill=\"url(#g)\" onload=\"alert(1)\" style=\"fill:red\"/>" +
            "<path d=\"M0 0L24 24\" stroke=\"url(https://evil.example/x)\"/>" +
            "<use href=\"https://evil.example/sprite.svg#a\"/><use href=\"#g\"/>");

        Assert.Contains("<circle cx=\"12\" cy=\"12\" r=\"10\" fill=\"url(#g)\" />", clean, StringComparison.Ordinal);
        Assert.Contains("<path d=\"M0 0L24 24\" />", clean, StringComparison.Ordinal);
        Assert.Contains("<use href=\"#g\" />", clean, StringComparison.Ordinal);
        foreach (var gone in new[] { "script", "alert", "style", "foreignObject", "xhtml", "<a", "image", "animate", "evil", "onload" })
        {
            Assert.DoesNotContain(gone, clean, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Theory]
    [InlineData("<!DOCTYPE svg [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><svg xmlns=\"http://www.w3.org/2000/svg\">&x;</svg>")]
    [InlineData("<html><body><svg xmlns=\"http://www.w3.org/2000/svg\"/></body></html>")]
    [InlineData("<svg><circle r=\"1\"/></svg>")]
    [InlineData("not an image at all")]
    public void Anything_but_a_readable_svg_image_is_refused(string text)
    {
        Assert.Null(SvgSanitizer.Sanitize(Encoding.UTF8.GetBytes(text)));
        Assert.NotNull(AppIconImage.Check(Encoding.UTF8.GetBytes(text)).Problem);
    }

    [Fact]
    public void Only_whole_small_images_are_kept()
    {
        var png = TestPng.Gradient(32, (0, 0, 0), (255, 255, 255));
        Assert.Equal("png", AppIconImage.Check(png).Extension);

        // Something stuck on the end could make it read as another type.
        Assert.NotNull(AppIconImage.Check([.. png, .. "<html><script>alert(1)</script>"u8.ToArray()]).Problem);
        Assert.NotNull(AppIconImage.Check(png[..^4]).Problem);
        Assert.NotNull(AppIconImage.Check(TestPng.Gradient(AppIconImage.MaxSide + 1, (0, 0, 0), (1, 1, 1))).Problem);
        Assert.NotNull(AppIconImage.Check(new byte[AppIconImage.MaxBytes + 1]).Problem);

        byte[] ico = [0, 0, 1, 0, 1, 0, 32, 32, 0, 0, 1, 0, 32, 0, .. BitConverter.GetBytes(png.Length), .. BitConverter.GetBytes(22), .. png];
        Assert.Equal("ico", AppIconImage.Check(ico).Extension);
        byte[] lyingIco = [0, 0, 1, 0, 1, 0, 32, 32, 0, 0, 1, 0, 32, 0, .. BitConverter.GetBytes(int.MaxValue), .. BitConverter.GetBytes(22), .. png];
        Assert.NotNull(AppIconImage.Check(lyingIco).Problem);
    }

    [Fact]
    public void Jpeg_and_webp_icons_need_a_readable_image_not_just_their_signature()
    {
        var jpeg = TestJpeg.Thumbnail();
        Assert.Equal("jpg", AppIconImage.Check(jpeg).Extension);
        Assert.NotNull(AppIconImage.Check([0xFF, 0xD8, 0xFF, .. "<svg onload=alert(1)>"u8.ToArray()]).Problem);
        Assert.NotNull(AppIconImage.Check(jpeg[..^2]).Problem);
        Assert.NotNull(AppIconImage.Check([.. jpeg, 0x00]).Problem);

        static byte[] WebP(params byte[][] chunks)
        {
            byte[] body = [.. "WEBP"u8, .. chunks.SelectMany(chunk => chunk)];
            return [.. "RIFF"u8, .. BitConverter.GetBytes(body.Length), .. body];
        }

        static byte[] Chunk(string type, byte[] payload) =>
            [.. Encoding.ASCII.GetBytes(type), .. BitConverter.GetBytes(payload.Length), .. payload, .. payload.Length % 2 == 1 ? new byte[1] : []];

        // Real 2x2 images, as libwebp writes them.
        var lossyFile = Convert.FromHexString(
            "524946463a00000057454250565038202e000000b001009d012a0200020001402625a00274ba0004300000fef1dc8ff80dd7c5b4cbffbd82ffdd82ffdd82ff5b0000");
        var losslessFile = Convert.FromHexString("524946461e000000574542505650384c110000002f0140000007508f22d7a3ff8188e87f0000");
        var lossy = lossyFile[12..];
        var lossless = losslessFile[12..];
        var extended = Chunk("VP8X", new byte[10]);
        Assert.Equal("webp", AppIconImage.Check(lossyFile).Extension);
        Assert.Equal("webp", AppIconImage.Check(losslessFile).Extension);
        // A key frame header whose first partition isn't there, or a lossless header with nothing after it.
        Assert.NotNull(AppIconImage.Check(WebP(Chunk("VP8 ", lossy[8..18]))).Problem);
        Assert.NotNull(AppIconImage.Check(WebP(Chunk("VP8L", lossless[8..13]))).Problem);
        Assert.Equal("webp", AppIconImage.Check(WebP(extended, Chunk("ALPH", [0]), lossy)).Extension);
        Assert.NotNull(AppIconImage.Check(WebP()).Problem);
        Assert.NotNull(AppIconImage.Check(WebP(extended)).Problem);
        Assert.NotNull(AppIconImage.Check(WebP(Chunk("EXIF", [1, 2]))).Problem);
        Assert.NotNull(AppIconImage.Check(WebP(Chunk("VP8 ", new byte[10]))).Problem);
        Assert.NotNull(AppIconImage.Check([.. WebP(lossless), 0x00]).Problem);
        // Every chunk must be whole and padded, and the chunks must fill the file exactly.
        Assert.NotNull(AppIconImage.Check(WebP(lossless[..^1])).Problem);
        Assert.NotNull(AppIconImage.Check(WebP(lossless, [.. "EXIF"u8, .. BitConverter.GetBytes(100)])).Problem);
        Assert.NotNull(AppIconImage.Check(WebP(extended, lossy, [.. "EXIF"u8, .. BitConverter.GetBytes(100)])).Problem);
        // An animation frame counts only with an image inside it.
        var animation = Chunk("ANIM", new byte[6]);
        Assert.NotNull(AppIconImage.Check(WebP(extended, animation, Chunk("ANMF", []))).Problem);
        Assert.NotNull(AppIconImage.Check(WebP(extended, animation, Chunk("ANMF", new byte[16]))).Problem);
        Assert.Equal("webp", AppIconImage.Check(WebP(extended, animation, Chunk("ANMF", [.. new byte[16], .. lossy]))).Extension);
    }

    [Fact]
    public void Icons_are_stored_by_their_content_and_read_back_only_by_a_stored_name()
    {
        using var data = new TempDirectory();
        var store = new AppIconStore(data.Path);
        var png = TestPng.Gradient(16, (0, 0, 0), (255, 255, 255));

        var (first, _) = store.Save(png);
        var (second, _) = store.Save(png);

        Assert.True(AppTileIcons.IsStoredName(first));
        Assert.Equal(first, second);
        Assert.Equal(png, store.Read(first!)!.Value.Bytes);
        File.WriteAllText(Path.Combine(data.Path, "secret.png"), "secret");
        Assert.Null(store.Read("../secret.png"));
        Assert.Null(store.Read("secret.png"));
    }

    [Fact]
    public async Task Icons_are_served_to_signed_in_users_as_sandboxed_images()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: TilesPolicy);
        var (id, _) = portal.Factory.Services.GetRequiredService<AppIconStore>().Save(Svg("<circle r=\"5\"/>"));
        var path = new Uri(AppIconEndpoints.IconPath(id!), UriKind.Relative);
        using var anonymous = portal.CreateBrowser();
        using (var refused = await anonymous.GetAsync(path, Ct))
        {
            Assert.NotEqual(HttpStatusCode.OK, refused.StatusCode);
        }

        using var browser = await SignInAsync(portal);
        using var served = await browser.GetAsync(path, Ct);

        Assert.Equal(HttpStatusCode.OK, served.StatusCode);
        Assert.Equal("image/svg+xml", served.Content.Headers.ContentType?.MediaType);
        Assert.Contains("sandbox", served.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Contains("default-src 'none'", served.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_admins_upload_icons_and_svgs_are_cleaned_on_the_way_in()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: TilesPolicy);
        using var browser = await SignInAsync(portal);
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup] = [];
        using (var refused = await UploadAsync(browser, Svg("<circle r=\"5\"/>")))
        {
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        }

        portal.Directory.GroupMembers[FakeDirectory.AdminGroup] = [FakeDirectory.Jordan.Sid];
        using var uploaded = await UploadAsync(browser, Svg("<script>alert(1)</script><circle r=\"5\"/>"));
        var id = JsonElement.Parse(await uploaded.Content.ReadAsStringAsync(Ct)).GetProperty("id").GetString()!;

        Assert.Equal(HttpStatusCode.OK, uploaded.StatusCode);
        Assert.EndsWith(".svg", id, StringComparison.Ordinal);
        var stored = Encoding.UTF8.GetString(portal.Factory.Services.GetRequiredService<AppIconStore>().Read(id)!.Value.Bytes);
        Assert.DoesNotContain("script", stored, StringComparison.Ordinal);
    }

    private static async Task<HttpResponseMessage> UploadAsync(HttpClient browser, byte[] image)
    {
        var token = PortalWithBroker.AntiforgeryToken(await browser.GetStringAsync(new Uri("/me", UriKind.Relative), Ct));
        using var form = new MultipartFormDataContent();
        form.Add(new StringContent(token), "__RequestVerificationToken");
        var file = new ByteArrayContent(image);
        file.Headers.ContentType = new MediaTypeHeaderValue("image/svg+xml");
        form.Add(file, AppIconEndpoints.IconField, "icon.svg");
        return await browser.PostAsync(new Uri(AppIconEndpoints.UploadPath, UriKind.Relative), form, Ct);
    }

    [Fact]
    public void An_svg_naming_a_part_both_ways_keeps_one_reference()
    {
        var clean = Encoding.UTF8.GetString(SvgSanitizer.Sanitize(Encoding.UTF8.GetBytes(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\"><defs><circle id=\"c\" r=\"4\"/></defs>" +
            "<use href=\"#c\" xlink:href=\"#c\"/></svg>"))!);

        Assert.Contains("<use href=\"#c\" />", clean, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_fetch_without_the_private_network_setting_never_reuses_a_connection_made_with_it()
    {
        var png = TestPng.Gradient(16, (0, 0, 0), (255, 255, 255));
        var whileAllowed = new FakeSite { ["https://nas.example.com/favicon.ico"] = () => Image(png) };
        var afterwards = new FakeSite { ["https://nas.example.com/favicon.ico"] = () => Image(png) };
        using var fetcher = new FaviconFetcher(allowPrivate => allowPrivate ? whileAllowed : afterwards, new FaviconLimits());

        Assert.NotNull((await fetcher.FetchAsync("https://nas.example.com", allowPrivateNetwork: true, Ct)).Icon);
        var asked = whileAllowed.Requests.Count;
        Assert.NotNull((await fetcher.FetchAsync("https://nas.example.com", allowPrivateNetwork: false, Ct)).Icon);

        Assert.Equal(asked, whileAllowed.Requests.Count);
        Assert.Contains("https://nas.example.com/favicon.ico", afterwards.Requests);
    }

    [Theory]
    [InlineData("http://jellyfin.example.com", false)]
    [InlineData("http://192.168.1.20", false)]
    [InlineData("https://127.0.0.1/", true)]
    [InlineData("https://localhost/", true)]
    [InlineData("https://169.254.169.254/latest/meta-data", true)]
    [InlineData("https://10.0.0.5/", false)]
    [InlineData("https://[::1]/", true)]
    [InlineData("https://[::ffff:127.0.0.1]/", true)]
    [InlineData("http://[fd00:ec2::254]/latest/meta-data/", true)]
    [InlineData("https://100.100.100.200/latest/meta-data/", true)]
    [InlineData("https://[64:ff9b::6464:64c8]/latest/meta-data/", true)]
    [InlineData("https://[2002:6464:64c8::1]/latest/meta-data/", true)]
    public async Task The_icon_fetcher_never_asks_loopback_link_local_or_private_addresses_unless_allowed(string url, bool allowPrivateNetwork)
    {
        var handler = new FakeSite();
        using var fetcher = new FaviconFetcher(handler, new FaviconLimits());

        var result = await fetcher.FetchAsync(url, allowPrivateNetwork, Ct);

        Assert.Null(result.Icon);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task A_name_that_resolves_to_loopback_is_refused_when_connecting()
    {
        var refused = await Assert.ThrowsAsync<FaviconRefusedException>(() => FaviconFetcher.AllowedAddressesAsync("localhost", allowPrivateNetwork: true, https: true, Ct));

        Assert.Contains("doesn't fetch from that address", refused.Message, StringComparison.Ordinal);
        // Cloud metadata on an address that otherwise counts as private: never, even with private networks allowed.
        await Assert.ThrowsAsync<FaviconRefusedException>(() => FaviconFetcher.AllowedAddressesAsync("fd00:ec2::254", allowPrivateNetwork: true, https: false, Ct));
        await Assert.ThrowsAsync<FaviconRefusedException>(() => FaviconFetcher.AllowedAddressesAsync("64:ff9b::6464:64c8", allowPrivateNetwork: true, https: true, Ct));
        // Other private addresses in those forms stay allowed with the setting on.
        Assert.NotEmpty(await FaviconFetcher.AllowedAddressesAsync("64:ff9b::c0a8:0114", allowPrivateNetwork: true, https: true, Ct));
    }

    [Fact]
    public async Task The_icon_fetcher_uses_the_icon_the_page_names()
    {
        var png = TestPng.Gradient(32, (0, 0, 0), (255, 255, 255));
        var handler = new FakeSite
        {
            ["https://jellyfin.example.com/"] = Page("<link rel=\"stylesheet\" href=\"/a.css\"><link rel=\"icon\" href=\"/web/icon.png\">"),
            ["https://jellyfin.example.com/web/icon.png"] = () => Image(png),
        };
        using var fetcher = new FaviconFetcher(handler, new FaviconLimits());

        var result = await fetcher.FetchAsync("https://jellyfin.example.com", allowPrivateNetwork: false, Ct);

        Assert.Equal(png, result.Icon);
    }

    [Fact]
    public async Task The_icon_fetcher_stops_at_its_size_redirect_and_time_limits()
    {
        var big = new byte[AppIconImage.MaxBytes + 10];
        var handler = new FakeSite
        {
            ["https://big.example.com/"] = Page("<link rel=\"icon\" href=\"/big.png\"><link rel=\"apple-touch-icon\" href=\"/streamed.png\">"),
            ["https://big.example.com/big.png"] = () => Image(big),
            ["https://big.example.com/streamed.png"] = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new MemoryStream(big)) },
            ["https://loop.example.com/"] = () => Redirect("https://loop.example.com/"),
            ["https://outside.example.com/"] = () => Redirect("http://8.8.8.8/"),
            ["https://inside.example.com/"] = () => Redirect("https://10.0.0.1/"),
            ["https://slow.example.com/"] = () => throw new InvalidOperationException("never reached"),
        };
        handler.Delay["https://slow.example.com/"] = Timeout.InfiniteTimeSpan;
        // Only the slow site gets the short time limit: on a busy machine the large downloads can take longer than that.
        using var fetcher = new FaviconFetcher(handler, new FaviconLimits());
        using var impatient = new FaviconFetcher(handler, new FaviconLimits { TotalTimeout = TimeSpan.FromMilliseconds(300) });

        Assert.Contains("too large", (await fetcher.FetchAsync("https://big.example.com", false, Ct)).Problem, StringComparison.Ordinal);
        Assert.Contains("redirects too many times", (await fetcher.FetchAsync("https://loop.example.com", false, Ct)).Problem, StringComparison.Ordinal);
        Assert.Equal(1 + 3, handler.Requests.Count(request => request == "https://loop.example.com/"));
        Assert.Contains("https", (await fetcher.FetchAsync("https://outside.example.com", false, Ct)).Problem, StringComparison.Ordinal);
        Assert.Contains("doesn't fetch from that address", (await fetcher.FetchAsync("https://inside.example.com", false, Ct)).Problem, StringComparison.Ordinal);
        Assert.DoesNotContain(handler.Requests, request => request.Contains("8.8.8.8", StringComparison.Ordinal) || request.Contains("10.0.0.1", StringComparison.Ordinal));
        Assert.Equal("The site took longer than 1 second to answer.", (await impatient.FetchAsync("https://slow.example.com", false, Ct)).Problem);
    }

    private static Func<HttpResponseMessage> Page(string html) =>
        () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($"<html><head>{html}</head></html>", Encoding.UTF8, "text/html") };

    private static HttpResponseMessage Image(byte[] bytes) => new(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };

    private static HttpResponseMessage Redirect(string to) => new(HttpStatusCode.Found) { Headers = { Location = new Uri(to) } };

    /// <summary>A pretend web: answers by exact address, 404 for the rest, and remembers what was asked.</summary>
    private sealed class FakeSite : HttpMessageHandler
    {
        private readonly Dictionary<string, Func<HttpResponseMessage>> _answers = new(StringComparer.Ordinal);

        public List<string> Requests { get; } = [];

        public Dictionary<string, TimeSpan> Delay { get; } = new(StringComparer.Ordinal);

        public Func<HttpResponseMessage> this[string url]
        {
            set => _answers[url] = value;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.AbsoluteUri;
            lock (Requests)
            {
                Requests.Add(url);
            }

            if (Delay.TryGetValue(url, out var delay))
            {
                await Task.Delay(delay, cancellationToken);
            }

            return _answers.TryGetValue(url, out var answer) ? answer() : new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }
}
