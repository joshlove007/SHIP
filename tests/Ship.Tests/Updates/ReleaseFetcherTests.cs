using Ship.Broker.Core.Updates;

namespace Ship.Tests.Updates;

public sealed class ReleaseFetcherTests : IDisposable
{
    private readonly ReleaseSigning _key = new();
    private readonly FakeGitHub _github = new();
    private readonly ReleaseDownloader _downloader;
    private readonly string _folder = Directory.CreateTempSubdirectory("ship-update-").FullName;

    public ReleaseFetcherTests() => _downloader = new ReleaseDownloader(_github);

    public void Dispose()
    {
        _downloader.Dispose();
        _key.Dispose();
        Directory.Delete(_folder, recursive: true);
    }

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private ReleaseFetcher Fetcher => new(_downloader, new ReleaseVerifier([_key.PublicPem]));

    private void Publish(string version, byte[]? exe = null, byte[]? manifest = null)
    {
        manifest ??= ReleaseSigning.Manifest(version);
        _github.ReleaseFile(version, "broker-manifest.json", manifest);
        _github.ReleaseFile(version, "broker-manifest.sig", _key.Sign(manifest));
        _github.ReleaseFile(version, "ship-broker.exe", exe ?? ReleaseSigning.Exe);
    }

    [Fact]
    public async Task A_genuine_release_is_staged_with_its_manifest_and_signature()
    {
        Publish("1.6.0");

        var (staged, check) = await Fetcher.FetchAsync("1.6.0", "1.5.3", "ship-broker.exe", _folder, Token);

        Assert.True(check.IsTrusted, check.Reason);
        Assert.Equal(ReleaseSigning.Exe, await File.ReadAllBytesAsync(staged!.FilePath, Token));
        Assert.True(File.Exists(Path.Combine(_folder, "broker-manifest.json")));
        Assert.True(File.Exists(Path.Combine(_folder, "broker-manifest.sig")));

        var (again, recheck) = await Fetcher.CheckStagedAsync("1.6.0", "1.5.3", "ship-broker.exe", _folder, Token);
        Assert.True(recheck.IsTrusted, recheck.Reason);
        Assert.Equal(staged.Sha256, again!.Sha256);
    }

    [Fact]
    public async Task A_file_that_isnt_the_signed_one_is_refused_and_removed()
    {
        Publish("1.6.0", exe: "something else"u8.ToArray());

        var (staged, check) = await Fetcher.FetchAsync("1.6.0", "1.5.3", "ship-broker.exe", _folder, Token);

        Assert.Null(staged);
        Assert.Equal(ReleaseRefusal.HashMismatch, check.Refusal);
        Assert.Empty(Directory.GetFiles(_folder));
    }

    [Fact]
    public async Task A_staged_file_changed_afterwards_is_refused_on_the_second_check()
    {
        Publish("1.6.0");
        var (staged, _) = await Fetcher.FetchAsync("1.6.0", "1.5.3", "ship-broker.exe", _folder, Token);
        await File.AppendAllTextAsync(staged!.FilePath, "!", Token);

        var (_, check) = await Fetcher.CheckStagedAsync("1.6.0", "1.5.3", "ship-broker.exe", _folder, Token);

        Assert.Equal(ReleaseRefusal.HashMismatch, check.Refusal);
    }

    [Fact]
    public async Task An_older_version_is_refused_before_anything_is_downloaded()
    {
        Publish("1.5.0");

        var (_, check) = await Fetcher.FetchAsync("1.5.0", "1.5.3", "ship-broker.exe", _folder, Token);

        Assert.Equal(ReleaseRefusal.NotNewer, check.Refusal);
        Assert.Empty(_github.Requested);
    }

    [Fact]
    public async Task An_older_signed_manifest_served_for_a_newer_version_is_refused()
    {
        // Someone replays 1.5.0's genuine manifest and signature at 1.6.0's address.
        Publish("1.6.0", manifest: ReleaseSigning.Manifest("1.5.0"));

        var (staged, check) = await Fetcher.FetchAsync("1.6.0", "1.5.3", "ship-broker.exe", _folder, Token);

        Assert.Null(staged);
        Assert.Equal(ReleaseRefusal.WrongVersion, check.Refusal);
        Assert.Empty(Directory.GetFiles(_folder));
    }

    [Fact]
    public async Task Without_a_pinned_key_nothing_is_downloaded()
    {
        Publish("1.6.0");
        var fetcher = new ReleaseFetcher(_downloader, new ReleaseVerifier([]));

        var (_, check) = await fetcher.FetchAsync("1.6.0", "1.5.3", "ship-broker.exe", _folder, Token);

        Assert.False(fetcher.CanVerify);
        Assert.Equal(ReleaseRefusal.NoKeys, check.Refusal);
        Assert.Empty(_github.Requested);
    }

    [Fact]
    public async Task The_daily_check_reads_only_the_latest_manifest()
    {
        var manifest = ReleaseSigning.Manifest("1.7.0");
        _github.Redirect("https://github.com/joshlove007/SHIP/releases/latest/download/broker-manifest.json", "https://github.com/joshlove007/SHIP/releases/download/v1.7.0/broker-manifest.json");
        _github.Redirect("https://github.com/joshlove007/SHIP/releases/latest/download/broker-manifest.sig", "https://github.com/joshlove007/SHIP/releases/download/v1.7.0/broker-manifest.sig");
        _github.ReleaseFile("1.7.0", "broker-manifest.json", manifest);
        _github.ReleaseFile("1.7.0", "broker-manifest.sig", _key.Sign(manifest));

        var check = await Fetcher.CheckLatestAsync("1.5.3", "ship-broker.exe", Token);

        Assert.True(check.IsTrusted, check.Reason);
        Assert.Equal("1.7.0", check.Verified!.Manifest.Version);
        Assert.DoesNotContain(_github.Requested, uri => uri.AbsolutePath.EndsWith("ship-broker.exe", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_download_that_trickles_forever_stops_at_the_time_limit_and_leaves_nothing()
    {
        Publish("1.6.0");
        var storage = "https://release-assets.githubusercontent.com/github-production-release-asset/1/1.6.0/ship-broker.exe?sig=x";
        _github.Routes[storage] = () => new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StreamContent(new TricklingStream()) };
        var fetcher = new ReleaseFetcher(_downloader, new ReleaseVerifier([_key.PublicPem]), TimeSpan.FromMilliseconds(300));

        var error = await Assert.ThrowsAsync<ReleaseDownloadException>(() => fetcher.FetchAsync("1.6.0", "1.5.3", "ship-broker.exe", _folder, Token));

        Assert.Contains("took longer", error.Message, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(_folder));
    }

    [Fact]
    public async Task Cancelling_leaves_nothing_behind()
    {
        Publish("1.6.0");
        var storage = "https://release-assets.githubusercontent.com/github-production-release-asset/1/1.6.0/ship-broker.exe?sig=x";
        _github.Routes[storage] = () => new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StreamContent(new TricklingStream()) };
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Token);
        cancel.CancelAfter(TimeSpan.FromMilliseconds(300));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Fetcher.FetchAsync("1.6.0", "1.5.3", "ship-broker.exe", _folder, cancel.Token));

        Assert.Empty(Directory.GetFiles(_folder));
    }

    /// <summary>A body that sends one byte every 20 ms and never ends.</summary>
    private sealed class TricklingStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(20, cancellationToken);
            buffer.Span[0] = 0;
            return 1;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
