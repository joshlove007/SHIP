using System.Net;
using System.Net.Http.Headers;
using Ship.Channel;

namespace Ship.Broker.Core.Updates;

/// <summary>
/// Downloads files of a SHIP release from the one place they can come from:
/// <c>https://github.com/joshlove007/SHIP/releases/download/v{version}/{name}</c>. The version is checked before it goes into
/// the address, only the broker's own file names are asked for, every redirect must stay on HTTPS and on GitHub's release
/// hosts, and each file has a size limit. Uses the system's proxy. Nothing here decides whether a file is trusted: that's
/// <see cref="ReleaseVerifier"/>.
/// </summary>
public sealed class ReleaseDownloader : IDisposable
{
    /// <summary>
    /// The longest a whole update's downloads may take. <see cref="ReleaseFetcher"/> enforces it over all of them, body included
    /// (the client's own timeout ends at the headers).
    /// </summary>
    public static readonly TimeSpan TotalTimeLimit = TimeSpan.FromMinutes(10);

    private const int MaxRedirects = 5;

    /// <summary>The files a broker ever downloads.</summary>
    public static IReadOnlyList<string> FileNames { get; } =
        [ReleaseVerifier.ManifestName, ReleaseVerifier.SignatureName, "ship-broker.exe", "ship-broker-linux-x64", "ship-broker-linux-arm64"];

    /// <summary>The hosts a download may be redirected to (GitHub keeps release files on its own storage hosts).</summary>
    public static IReadOnlyList<string> AllowedHosts { get; } =
        ["github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"];

    private readonly HttpClient _client;

    /// <summary>A downloader using the system's proxy settings.</summary>
    public ReleaseDownloader()
        : this(new SocketsHttpHandler { AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.None, UseProxy = true })
    {
    }

    /// <param name="handler">Tests pass a fake. Redirects are followed here, so it shouldn't follow them itself.</param>
    public ReleaseDownloader(HttpMessageHandler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        _client = new HttpClient(handler, disposeHandler: true) { Timeout = TotalTimeLimit };
        _client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SHIP-Broker", "1"));
    }

    /// <summary>The address of <paramref name="name"/> in release <paramref name="version"/>.</summary>
    /// <exception cref="ArgumentException">The version isn't one, or the name isn't a broker file.</exception>
    public static Uri FileUri(string version, string name)
    {
        if (!ReleaseVersion.IsValid(version))
        {
            throw new ArgumentException("That isn't a release version.", nameof(version));
        }

        CheckName(name);
        return new Uri($"https://github.com/{ReleaseKeys.Repository}/releases/download/v{version}/{name}", UriKind.Absolute);
    }

    /// <summary>The address of <paramref name="name"/> in the newest release (not a prerelease).</summary>
    public static Uri LatestFileUri(string name)
    {
        CheckName(name);
        return new Uri($"https://github.com/{ReleaseKeys.Repository}/releases/latest/download/{name}", UriKind.Absolute);
    }

    /// <summary>Downloads a small file into memory.</summary>
    /// <exception cref="ReleaseDownloadException">It couldn't be downloaded, or it's bigger than <paramref name="maxBytes"/>.</exception>
    public async Task<byte[]> GetBytesAsync(Uri address, int maxBytes, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        await DownloadAsync(address, buffer, maxBytes, cancellationToken);
        return buffer.ToArray();
    }

    /// <summary>Downloads a file into <paramref name="destination"/>, which is created and must not exist yet.</summary>
    /// <param name="hash">Fed every byte as it arrives, so what is checked is what was downloaded, not what is on disk later.</param>
    /// <returns>The number of bytes written.</returns>
    /// <exception cref="ReleaseDownloadException">It couldn't be downloaded, or it's bigger than <paramref name="maxBytes"/>.</exception>
    public async Task<long> GetFileAsync(Uri address, string destination, long maxBytes, CancellationToken cancellationToken, System.Security.Cryptography.IncrementalHash? hash = null)
    {
        var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        try
        {
            long written;
            await using (file)
            {
                written = await DownloadAsync(address, file, maxBytes, cancellationToken, hash);
            }

            return written;
        }
        catch
        {
            TryDelete(destination);
            throw;
        }
    }

    private async Task<long> DownloadAsync(Uri address, Stream destination, long maxBytes, CancellationToken cancellationToken, System.Security.Cryptography.IncrementalHash? hash = null)
    {
        ArgumentNullException.ThrowIfNull(address);
        CheckAddress(address, first: true);
        if (!address.AbsolutePath.StartsWith($"/{ReleaseKeys.Repository}/releases/", StringComparison.Ordinal))
        {
            throw new ArgumentException("Only SHIP's own release files are downloaded.", nameof(address));
        }

        var current = address;
        for (var hop = 0; ; hop++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            HttpResponseMessage response;
            try
            {
                response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            }
            catch (HttpRequestException ex)
            {
                throw new ReleaseDownloadException($"couldn't reach GitHub to download the release ({ex.HttpRequestError})", ex);
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new ReleaseDownloadException("the download from GitHub took too long", ex);
            }

            using (response)
            {
                // A handler that followed a redirect by itself still has to have ended up somewhere allowed.
                if (response.RequestMessage?.RequestUri is { } final && final != current)
                {
                    CheckAddress(final, first: false);
                }

                if (IsRedirect(response.StatusCode))
                {
                    if (hop >= MaxRedirects || response.Headers.Location is not { } location)
                    {
                        throw new ReleaseDownloadException("GitHub redirected the download too many times");
                    }

                    current = location.IsAbsoluteUri ? location : new Uri(current, location);
                    CheckAddress(current, first: false);
                    continue;
                }

                if (response.StatusCode == HttpStatusCode.NotFound)
                {
                    throw new ReleaseDownloadException("the release or one of its files isn't on GitHub (older releases have no signed manifest)");
                }

                if (!response.IsSuccessStatusCode)
                {
                    throw new ReleaseDownloadException($"GitHub answered {(int)response.StatusCode} to the download");
                }

                if (response.Content.Headers.ContentLength is { } length && length > maxBytes)
                {
                    throw new ReleaseDownloadException("the file on GitHub is bigger than any genuine release file");
                }

                try
                {
                    await using var body = await response.Content.ReadAsStreamAsync(cancellationToken);
                    var buffer = new byte[81920];
                    long total = 0;
                    int read;
                    while ((read = await body.ReadAsync(buffer, cancellationToken)) > 0)
                    {
                        total += read;
                        if (total > maxBytes)
                        {
                            throw new ReleaseDownloadException("the file on GitHub is bigger than any genuine release file");
                        }

                        hash?.AppendData(buffer, 0, read);
                        await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                    }

                    return total;
                }
                catch (Exception ex) when (ex is HttpRequestException or IOException)
                {
                    throw new ReleaseDownloadException("the download from GitHub broke off", ex);
                }
                catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
                {
                    throw new ReleaseDownloadException("the download from GitHub took too long", ex);
                }
            }
        }
    }

    private static bool IsRedirect(HttpStatusCode status) =>
        status is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect;

    private static void CheckAddress(Uri address, bool first)
    {
        if (!address.IsAbsoluteUri || address.Scheme != Uri.UriSchemeHttps || !address.IsDefaultPort || !string.IsNullOrEmpty(address.UserInfo))
        {
            throw new ReleaseDownloadException("the download was sent somewhere other than GitHub over HTTPS, so it was stopped");
        }

        var host = address.IdnHost.TrimEnd('.');
        var allowed = first
            ? string.Equals(host, "github.com", StringComparison.OrdinalIgnoreCase)
            : AllowedHosts.Contains(host, StringComparer.OrdinalIgnoreCase);
        if (!allowed)
        {
            throw new ReleaseDownloadException("the download was sent somewhere other than GitHub over HTTPS, so it was stopped");
        }
    }

    private static void CheckName(string name)
    {
        if (!FileNames.Contains(name, StringComparer.Ordinal))
        {
            throw new ArgumentException("That isn't a broker release file.", nameof(name));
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

    public void Dispose() => _client.Dispose();
}

/// <summary>A release file couldn't be downloaded. The message says why in words an admin can act on.</summary>
public sealed class ReleaseDownloadException : Exception
{
    public ReleaseDownloadException()
    {
    }

    public ReleaseDownloadException(string message)
        : base(message)
    {
    }

    public ReleaseDownloadException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
