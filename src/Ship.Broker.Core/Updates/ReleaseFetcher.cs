namespace Ship.Broker.Core.Updates;

/// <summary>A release that was downloaded and checked: where its file now is, and what vouched for it.</summary>
public sealed record StagedRelease(VerifiedManifest Verified, string FileName, string FilePath, string Sha256)
{
    public string Version => Verified.Manifest.Version;
}

/// <summary>
/// Downloads a release's manifest and signature, checks them, then downloads the broker file and checks its hash. The three
/// files are left side by side in a staging folder, so whatever installs them can check them again itself.
/// </summary>
public sealed class ReleaseFetcher(ReleaseDownloader downloader, ReleaseVerifier verifier)
{
    /// <summary>Whether this build can check releases at all (a key is pinned).</summary>
    public bool CanVerify => verifier.HasKeys;

    /// <summary>
    /// Fetches <paramref name="fileName"/> of release <paramref name="version"/> into <paramref name="folder"/>, which must exist
    /// and be empty. Nothing is left there unless every check passed.
    /// </summary>
    /// <returns>The staged release, or the refusal.</returns>
    /// <exception cref="ReleaseDownloadException">A file couldn't be downloaded.</exception>
    public async Task<(StagedRelease? Staged, ReleaseCheck Check)> FetchAsync(
        string version, string? runningVersion, string fileName, string folder, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(folder);
        if (!verifier.HasKeys)
        {
            return (null, ReleaseCheck.NoKeys);
        }

        // Refuse a downgrade before downloading anything.
        if (ReleaseVerifier.CheckNewer(version, runningVersion) is { } early)
        {
            return (null, early);
        }

        var manifest = await downloader.GetBytesAsync(ReleaseDownloader.FileUri(version, ReleaseVerifier.ManifestName), ReleaseVerifier.MaxManifestBytes, cancellationToken);
        var signature = await downloader.GetBytesAsync(ReleaseDownloader.FileUri(version, ReleaseVerifier.SignatureName), ReleaseVerifier.MaxSignatureBytes, cancellationToken);
        var check = verifier.CheckManifest(manifest, signature, version, runningVersion, fileName);
        if (check.Verified is not { } verified)
        {
            return (null, check);
        }

        var path = Path.Combine(folder, fileName);
        await downloader.GetFileAsync(ReleaseDownloader.FileUri(version, fileName), path, ReleaseVerifier.MaxFileBytes, cancellationToken);
        bool matches;
        string sha256;
        await using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true))
        {
            (matches, sha256) = await ReleaseVerifier.CheckFileAsync(verified, fileName, file, cancellationToken);
        }

        if (!matches)
        {
            File.Delete(path);
            return (null, ReleaseCheck.Refuse(ReleaseRefusal.HashMismatch, $"the downloaded {fileName} isn't the file the signed manifest lists"));
        }

        await File.WriteAllBytesAsync(Path.Combine(folder, ReleaseVerifier.ManifestName), manifest, cancellationToken);
        await File.WriteAllBytesAsync(Path.Combine(folder, ReleaseVerifier.SignatureName), signature, cancellationToken);
        return (new StagedRelease(verified, fileName, path, sha256), check);
    }

    /// <summary>
    /// Checks the staged files in <paramref name="folder"/> again, as the updater does before it installs them: the same checks,
    /// on the files as they are now on disk.
    /// </summary>
    public async Task<(StagedRelease? Staged, ReleaseCheck Check)> CheckStagedAsync(
        string version, string? runningVersion, string fileName, string folder, CancellationToken cancellationToken)
    {
        var manifestPath = Path.Combine(folder, ReleaseVerifier.ManifestName);
        var signaturePath = Path.Combine(folder, ReleaseVerifier.SignatureName);
        var path = Path.Combine(folder, fileName);
        if (!File.Exists(manifestPath) || !File.Exists(signaturePath) || !File.Exists(path) ||
            new FileInfo(manifestPath).Length > ReleaseVerifier.MaxManifestBytes || new FileInfo(signaturePath).Length > ReleaseVerifier.MaxSignatureBytes)
        {
            return (null, ReleaseCheck.Refuse(ReleaseRefusal.NoFile, "the staged release is incomplete"));
        }

        var manifest = await File.ReadAllBytesAsync(manifestPath, cancellationToken);
        var signature = await File.ReadAllBytesAsync(signaturePath, cancellationToken);
        var check = verifier.CheckManifest(manifest, signature, version, runningVersion, fileName);
        if (check.Verified is not { } verified)
        {
            return (null, check);
        }

        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        var (matches, sha256) = await ReleaseVerifier.CheckFileAsync(verified, fileName, file, cancellationToken);
        return matches
            ? (new StagedRelease(verified, fileName, path, sha256), check)
            : (null, ReleaseCheck.Refuse(ReleaseRefusal.HashMismatch, $"the staged {fileName} isn't the file the signed manifest lists"));
    }

    /// <summary>
    /// The newest release, if it is newer than <paramref name="runningVersion"/> and correctly signed. Downloads only the manifest
    /// and signature; never installs anything.
    /// </summary>
    public async Task<ReleaseCheck> CheckLatestAsync(string? runningVersion, string fileName, CancellationToken cancellationToken)
    {
        if (!verifier.HasKeys)
        {
            return ReleaseCheck.NoKeys;
        }

        var manifest = await downloader.GetBytesAsync(ReleaseDownloader.LatestFileUri(ReleaseVerifier.ManifestName), ReleaseVerifier.MaxManifestBytes, cancellationToken);
        var signature = await downloader.GetBytesAsync(ReleaseDownloader.LatestFileUri(ReleaseVerifier.SignatureName), ReleaseVerifier.MaxSignatureBytes, cancellationToken);
        return verifier.CheckManifest(manifest, signature, null, runningVersion, fileName);
    }
}
