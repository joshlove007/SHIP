namespace Ship.Broker.Core.Updates;

/// <summary>A release that was downloaded and checked: where its file now is, and what vouched for it.</summary>
public sealed record StagedRelease(VerifiedManifest Verified, string FileName, string FilePath, string Sha256)
{
    public string Version => Verified.Manifest.Version;
}

/// <summary>
/// Downloads a release's manifest and signature, checks them, then downloads the broker file, hashing it as it arrives. The
/// three files are left side by side in a staging folder, so whatever installs them can check them again itself. All of it
/// together must finish within <see cref="ReleaseDownloader.TotalTimeLimit"/>.
/// </summary>
public sealed class ReleaseFetcher(ReleaseDownloader downloader, ReleaseVerifier verifier, TimeSpan? timeLimit = null)
{
    private readonly TimeSpan _timeLimit = timeLimit ?? ReleaseDownloader.TotalTimeLimit;

    /// <summary>Whether this build can check releases at all (a key is pinned).</summary>
    public bool CanVerify => verifier.HasKeys;

    /// <summary>
    /// Fetches <paramref name="fileName"/> of release <paramref name="version"/> into <paramref name="folder"/>, which must exist
    /// and be empty. Nothing is left there unless every check passed.
    /// </summary>
    /// <returns>The staged release, or the refusal.</returns>
    /// <exception cref="ReleaseDownloadException">A file couldn't be downloaded, or it all took too long.</exception>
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

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(_timeLimit);
        var path = Path.Combine(folder, fileName);
        var manifestPath = Path.Combine(folder, ReleaseVerifier.ManifestName);
        var signaturePath = Path.Combine(folder, ReleaseVerifier.SignatureName);
        var done = false;
        try
        {
            var manifest = await downloader.GetBytesAsync(ReleaseDownloader.FileUri(version, ReleaseVerifier.ManifestName), ReleaseVerifier.MaxManifestBytes, limit.Token);
            var signature = await downloader.GetBytesAsync(ReleaseDownloader.FileUri(version, ReleaseVerifier.SignatureName), ReleaseVerifier.MaxSignatureBytes, limit.Token);
            var check = verifier.CheckManifest(manifest, signature, version, runningVersion, fileName);
            if (check.Verified is not { } verified)
            {
                return (null, check);
            }

            using var hash = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
            await downloader.GetFileAsync(ReleaseDownloader.FileUri(version, fileName), path, ReleaseVerifier.MaxFileBytes, limit.Token, hash);
            var sha256 = hash.GetHashAndReset();
            if (!ReleaseVerifier.MatchesHash(verified, fileName, sha256))
            {
                return (null, ReleaseCheck.Refuse(ReleaseRefusal.HashMismatch, $"the downloaded {fileName} isn't the file the signed manifest lists"));
            }

            await File.WriteAllBytesAsync(manifestPath, manifest, limit.Token);
            await File.WriteAllBytesAsync(signaturePath, signature, limit.Token);
            done = true;
            return (new StagedRelease(verified, fileName, path, Convert.ToHexStringLower(sha256)), check);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ReleaseDownloadException($"the download took longer than {_timeLimit.TotalMinutes:0.#} minutes", ex);
        }
        finally
        {
            if (!done)
            {
                foreach (var leftover in new[] { path, manifestPath, signaturePath })
                {
                    TryDelete(leftover);
                }
            }
        }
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

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(_timeLimit);
        try
        {
            var manifest = await downloader.GetBytesAsync(ReleaseDownloader.LatestFileUri(ReleaseVerifier.ManifestName), ReleaseVerifier.MaxManifestBytes, limit.Token);
            var signature = await downloader.GetBytesAsync(ReleaseDownloader.LatestFileUri(ReleaseVerifier.SignatureName), ReleaseVerifier.MaxSignatureBytes, limit.Token);
            return verifier.CheckManifest(manifest, signature, null, runningVersion, fileName);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ReleaseDownloadException($"the check took longer than {_timeLimit.TotalMinutes:0.#} minutes", ex);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
