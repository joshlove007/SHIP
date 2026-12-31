using System.Text.RegularExpressions;

namespace Ship.Tests;

/// <summary>MudBlazor's stylesheet and script go out compressed by the fingerprinted names pages link to; pages don't.</summary>
public partial class PackageAssetCompressionTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [GeneratedRegex("_content/MudBlazor/MudBlazor\\.min\\.[a-z0-9]+\\.(css|js)")]
    private static partial Regex MudBlazorFile();

    [Fact]
    public async Task Fingerprinted_package_files_are_compressed_and_pages_are_not()
    {
        using var factory = new PortalFactory();
        using var browser = factory.CreateClient();
        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), Ct);
        var files = MudBlazorFile().Matches(page).Select(match => match.Value).Distinct().ToList();
        Assert.Equal(2, files.Count);

        foreach (var file in files)
        {
            foreach (var encoding in new[] { "br", "gzip" })
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, "/" + file);
                request.Headers.Add("Accept-Encoding", encoding);
                using var response = await browser.SendAsync(request, Ct);
                response.EnsureSuccessStatusCode();
                Assert.Equal([encoding], response.Content.Headers.ContentEncoding);
            }

            using var plain = await browser.GetAsync(new Uri("/" + file, UriKind.Relative), Ct);
            Assert.Empty(plain.Content.Headers.ContentEncoding);
        }

        using var asked = new HttpRequestMessage(HttpMethod.Get, "/signin");
        asked.Headers.Add("Accept-Encoding", "br");
        using var signIn = await browser.SendAsync(asked, Ct);
        Assert.Empty(signIn.Content.Headers.ContentEncoding);
    }
}
