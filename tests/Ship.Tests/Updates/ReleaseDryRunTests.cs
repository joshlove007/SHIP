using Ship.Broker.Core.Updates;

namespace Ship.Tests.Updates;

/// <summary>
/// Run by the release workflow, not by CI: the manifest the workflow just wrote, signed with a key made for that run, must pass
/// the broker's real checks. Skipped (which fails the workflow's step) without the workflow's environment variables.
/// </summary>
public sealed class ReleaseDryRunTests
{
    [Fact]
    public async Task The_release_workflows_manifest_passes_the_brokers_checks()
    {
        var folder = Environment.GetEnvironmentVariable("SHIP_RELEASE_DRYRUN_FOLDER");
        var key = Environment.GetEnvironmentVariable("SHIP_RELEASE_DRYRUN_KEY");
        var version = Environment.GetEnvironmentVariable("SHIP_RELEASE_DRYRUN_VERSION");
        Assert.SkipWhen(folder is null || key is null || version is null, "Only the release workflow runs this.");

        var verifier = new ReleaseVerifier([await File.ReadAllTextAsync(key!, TestContext.Current.CancellationToken)]);
        using var downloader = new ReleaseDownloader(new HttpClientHandler());
        // Any version older than every release: a prerelease, so a dry run's prerelease version is accepted too.
        var (staged, check) = await new ReleaseFetcher(downloader, verifier).CheckStagedAsync(version!, "0.0.0-0", "ship-broker.exe", folder!, TestContext.Current.CancellationToken);

        Assert.True(check.IsTrusted, check.Reason);
        Assert.Equal(version, staged!.Version);
        Assert.Equal(40, check.Verified!.Manifest.Commit.Length);
        Assert.Equal(["ship-broker-linux-arm64", "ship-broker-linux-x64", "ship-broker.exe"], check.Verified.Manifest.Files.Keys.Order(StringComparer.Ordinal));
    }
}
