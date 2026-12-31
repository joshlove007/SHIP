using System.Net;
using Ship.Broker.Core.Updates;

namespace Ship.Tests.Updates;

public sealed class ReleaseDownloaderTests : IDisposable
{
    private readonly FakeGitHub _github = new();
    private readonly ReleaseDownloader _downloader;
    private readonly string _folder = Directory.CreateTempSubdirectory("ship-update-").FullName;

    public ReleaseDownloaderTests() => _downloader = new ReleaseDownloader(_github);

    public void Dispose()
    {
        _downloader.Dispose();
        Directory.Delete(_folder, recursive: true);
    }

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public void Only_the_fixed_release_address_is_built()
    {
        Assert.Equal("https://github.com/joshlove007/SHIP/releases/download/v1.6.0/ship-broker.exe", ReleaseDownloader.FileUri("1.6.0", "ship-broker.exe").AbsoluteUri);
        Assert.Equal("https://github.com/joshlove007/SHIP/releases/latest/download/broker-manifest.json",
            ReleaseDownloader.LatestFileUri("broker-manifest.json").AbsoluteUri);
    }

    [Theory]
    [InlineData("../1.6.0")]
    [InlineData("v1.6.0")]
    [InlineData("")]
    [InlineData("1.6.0/../../evil")]
    [InlineData("1.6.0?x=1")]
    public void A_version_that_isnt_one_never_reaches_an_address(string version) =>
        Assert.Throws<ArgumentException>(() => ReleaseDownloader.FileUri(version, "ship-broker.exe"));

    [Theory]
    [InlineData("install-broker.ps1")]
    [InlineData("../ship-broker.exe")]
    [InlineData("evil.exe")]
    public void Only_broker_files_are_asked_for(string name) => Assert.Throws<ArgumentException>(() => ReleaseDownloader.FileUri("1.6.0", name));

    [Fact]
    public async Task A_release_file_is_followed_to_GitHubs_storage()
    {
        _github.ReleaseFile("1.6.0", "ship-broker.exe", [1, 2, 3]);

        var bytes = await _downloader.GetBytesAsync(ReleaseDownloader.FileUri("1.6.0", "ship-broker.exe"), 100, Token);

        Assert.Equal([1, 2, 3], bytes);
        Assert.Equal(2, _github.Requested.Count);
    }

    [Theory]
    [InlineData("http://release-assets.githubusercontent.com/x")]
    [InlineData("https://evil.example/x")]
    [InlineData("https://github.com.evil.example/x")]
    [InlineData("https://release-assets.githubusercontent.com:8443/x")]
    [InlineData("https://user@objects.githubusercontent.com/x")]
    [InlineData("file:///C:/Windows/notepad.exe")]
    public async Task A_redirect_anywhere_else_is_refused(string location)
    {
        _github.Redirect("https://github.com/joshlove007/SHIP/releases/download/v1.6.0/ship-broker.exe", location);
        _github.File(location, [1]);

        await Assert.ThrowsAsync<ReleaseDownloadException>(() => _downloader.GetBytesAsync(ReleaseDownloader.FileUri("1.6.0", "ship-broker.exe"), 100, Token));
        Assert.Single(_github.Requested);
    }

    [Fact]
    public async Task Only_GitHub_over_HTTPS_is_asked_at_all()
    {
        await Assert.ThrowsAsync<ReleaseDownloadException>(() => _downloader.GetBytesAsync(new Uri("http://github.com/joshlove007/SHIP/releases/download/v1.6.0/ship-broker.exe"), 100, Token));
        await Assert.ThrowsAsync<ReleaseDownloadException>(() => _downloader.GetBytesAsync(new Uri("https://objects.githubusercontent.com/joshlove007/SHIP/releases/x"), 100, Token));
        await Assert.ThrowsAsync<ArgumentException>(() => _downloader.GetBytesAsync(new Uri("https://github.com/someone/else/releases/download/v1.6.0/x"), 100, Token));
        Assert.Empty(_github.Requested);
    }

    [Fact]
    public async Task Endless_redirects_stop()
    {
        _github.Redirect("https://github.com/joshlove007/SHIP/releases/download/v1.6.0/ship-broker.exe", "https://github.com/joshlove007/SHIP/releases/download/v1.6.0/ship-broker.exe");

        await Assert.ThrowsAsync<ReleaseDownloadException>(() => _downloader.GetBytesAsync(ReleaseDownloader.FileUri("1.6.0", "ship-broker.exe"), 100, Token));
    }

    [Fact]
    public async Task A_file_bigger_than_its_limit_is_refused_and_not_left_behind()
    {
        _github.ReleaseFile("1.6.0", "ship-broker.exe", new byte[101]);
        var path = Path.Combine(_folder, "ship-broker.exe");

        await Assert.ThrowsAsync<ReleaseDownloadException>(() => _downloader.GetFileAsync(ReleaseDownloader.FileUri("1.6.0", "ship-broker.exe"), path, 100, Token));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task A_missing_release_says_so()
    {
        var error = await Assert.ThrowsAsync<ReleaseDownloadException>(() => _downloader.GetBytesAsync(ReleaseDownloader.FileUri("1.6.0", "broker-manifest.json"), 100, Token));
        Assert.Contains("isn't on GitHub", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_server_error_is_refused()
    {
        _github.Routes["https://github.com/joshlove007/SHIP/releases/download/v1.6.0/ship-broker.exe"] = () => new HttpResponseMessage(HttpStatusCode.InternalServerError);

        await Assert.ThrowsAsync<ReleaseDownloadException>(() => _downloader.GetBytesAsync(ReleaseDownloader.FileUri("1.6.0", "ship-broker.exe"), 100, Token));
    }
}
