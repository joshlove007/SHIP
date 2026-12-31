using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Ship.Channel;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

public class ProfilePhotoUploadTests
{
    private static async Task<(HttpClient Browser, string Token)> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var page = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), TestContext.Current.CancellationToken);
        return (browser, PortalWithBroker.AntiforgeryToken(page));
    }

    private static MultipartFormDataContent Upload(string? token, byte[] photo, byte[]? thumbnail = null)
    {
        var content = new MultipartFormDataContent();
        if (token is not null)
        {
            content.Add(new StringContent(token), "__RequestVerificationToken");
        }

        content.Add(Jpeg(photo), "photo", "photo.jpg");
        content.Add(Jpeg(thumbnail ?? TestJpeg.Thumbnail()), "thumbnail", "thumbnail.jpg");
        return content;
    }

    private static ByteArrayContent Jpeg(byte[] bytes) => new(bytes) { Headers = { ContentType = new MediaTypeHeaderValue("image/jpeg") } };

    private static Task<HttpResponseMessage> PostAsync(HttpClient browser, HttpContent content) =>
        browser.PostAsync(new Uri("/me/photo", UriKind.Relative), content, TestContext.Current.CancellationToken);

    private static async Task<string?> MessageAsync(HttpResponseMessage response) =>
        JsonElement.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).GetProperty("message").GetString();

    [Fact]
    public async Task The_profile_page_offers_editing_the_details_and_photo()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        var (browser, _) = await SignInAsync(portal);
        using (browser)
        {
            var page = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), TestContext.Current.CancellationToken);

            Assert.Contains("aria-label=\"Add a photo\"", page, StringComparison.Ordinal);
            Assert.Contains("Contact details", page, StringComparison.Ordinal);
            Assert.Contains("Edit", page, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_signed_in_upload_reaches_the_broker_and_the_new_photo_is_served()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        var (browser, token) = await SignInAsync(portal);
        var photo = TestJpeg.Photo();
        using (browser)
        using (var content = Upload(token, photo))
        using (var response = await PostAsync(browser, content))
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            // What the dialog raises dock:changed on.
            Assert.True(JsonElement.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).GetProperty("saved").GetBoolean());
            Assert.Equal(photo, portal.Directory.Written(FakeDirectory.Jordan, ProfileAttributes.Photo)?.Binary);

            using var served = await browser.GetAsync(new Uri("/me/photo", UriKind.Relative), TestContext.Current.CancellationToken);
            Assert.Equal("image/jpeg", served.Content.Headers.ContentType?.MediaType);
            Assert.Equal(photo, await served.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        }
    }

    [Fact]
    public async Task Uploads_without_an_antiforgery_token_are_rejected()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        var (browser, _) = await SignInAsync(portal);
        using (browser)
        using (var content = Upload(token: null, TestJpeg.Photo()))
        using (var response = await PostAsync(browser, content))
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Empty(portal.Directory.WriteAttempts);
        }
    }

    [Fact]
    public async Task Uploads_need_a_signed_in_user()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken);
        using var content = Upload(PortalWithBroker.AntiforgeryToken(page), TestJpeg.Photo());

        using var response = await PostAsync(browser, content);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(portal.Directory.WriteAttempts);
    }

    [Theory]
    [InlineData(ProfilePhotoLimits.MaxPhotoBytes + 1, 4_000)]
    [InlineData(40_000, ProfilePhotoLimits.MaxThumbnailBytes + 1)]
    [InlineData(2 * 1024 * 1024, 4_000)]
    public async Task Oversized_uploads_are_rejected_before_reaching_the_broker(int photoBytes, int thumbnailBytes)
    {
        await using var portal = await PortalWithBroker.StartAsync();
        var (browser, token) = await SignInAsync(portal);
        using (browser)
        using (var content = Upload(token, TestJpeg.Create(512, 512, photoBytes), TestJpeg.Create(96, 96, thumbnailBytes)))
        using (var response = await PostAsync(browser, content))
        {
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
            Assert.Empty(portal.Directory.WriteAttempts);
        }
    }

    [Fact]
    public async Task A_file_that_isnt_a_jpeg_is_refused_with_the_brokers_reason()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        var (browser, token) = await SignInAsync(portal);
        using (browser)
        using (var content = Upload(token, [0x89, 0x50, 0x4E, 0x47, .. new byte[5000]]))
        using (var response = await PostAsync(browser, content))
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains("JPEG", await MessageAsync(response), StringComparison.Ordinal);
            Assert.Empty(portal.Directory.WriteAttempts);
        }
    }
}
