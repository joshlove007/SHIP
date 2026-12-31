using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Ship.Channel;

namespace Ship.Broker.Core.Updates;

/// <summary>
/// <c>broker-manifest.json</c> as the release workflow writes it: which release this is and the SHA-256 of each broker file.
/// </summary>
public sealed record ReleaseManifest(string Product, string Repository, string Version, string Commit, IReadOnlyDictionary<string, string> Files);

/// <summary>A manifest whose signature checked out, and which pinned key signed it (<see cref="ReleaseVerifier.KeyId"/>).</summary>
public sealed record VerifiedManifest(ReleaseManifest Manifest, string KeyId);

public enum ReleaseRefusal
{
    None,

    /// <summary>No public key is pinned in this build, so nothing can be trusted.</summary>
    NoKeys,

    /// <summary>The manifest, signature or file is bigger than any genuine one.</summary>
    TooLarge,

    /// <summary>Neither pinned key signed exactly these bytes.</summary>
    BadSignature,

    /// <summary>Signed, but not a manifest this broker understands.</summary>
    Unreadable,

    WrongProduct,
    WrongRepository,

    /// <summary>Not the version that was asked for.</summary>
    WrongVersion,

    /// <summary>The same as, or older than, the broker that is running: SHIP never goes back.</summary>
    NotNewer,

    /// <summary>A prerelease, offered to a broker that runs a release.</summary>
    Prerelease,

    /// <summary>The manifest lists no such file.</summary>
    NoFile,

    /// <summary>The file isn't the one the manifest lists.</summary>
    HashMismatch,
}

/// <summary>The outcome of a check: the manifest when it can be trusted, otherwise why not.</summary>
public sealed record ReleaseCheck(VerifiedManifest? Verified, ReleaseRefusal Refusal, string Reason)
{
    public bool IsTrusted => Verified is not null;

    /// <summary>The refusal of a build that has no release key pinned.</summary>
    public static ReleaseCheck NoKeys { get; } =
        new(null, ReleaseRefusal.NoKeys, "this broker has no release signing key pinned yet, so it can't check a release");

    internal static ReleaseCheck Refuse(ReleaseRefusal refusal, string reason) => new(null, refusal, reason);
}

/// <summary>
/// Decides whether a downloaded release may be installed: the manifest's exact bytes are signed (ECDSA P-256, SHA-256, DER) by
/// one of the pinned keys, it names this product, repository and the version asked for, that version is newer than the
/// running one, and the file's SHA-256 is the one it lists. Pure: no files, no network, no clock.
/// </summary>
public sealed class ReleaseVerifier
{
    public const string ManifestName = "broker-manifest.json";
    public const string SignatureName = "broker-manifest.sig";
    public const int MaxManifestBytes = 64 * 1024;
    public const int MaxSignatureBytes = 1024;
    public const long MaxFileBytes = 300L * 1024 * 1024;

    private static readonly JsonSerializerOptions ManifestJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        NumberHandling = JsonNumberHandling.Strict,
        MaxDepth = 4,
    };

    private readonly (ECDsa Key, string Id)[] _keys;

    /// <summary>A verifier that trusts the keys compiled into this build (<see cref="ReleaseKeys.Pinned"/>).</summary>
    public ReleaseVerifier()
        : this(ReleaseKeys.Pinned)
    {
    }

    /// <param name="publicKeys">PEM public keys (ECDSA P-256). Only tests and the release workflow's dry run pass others.</param>
    /// <exception cref="ArgumentException">A key isn't an ECDSA P-256 public key.</exception>
    public ReleaseVerifier(IEnumerable<string> publicKeys)
    {
        ArgumentNullException.ThrowIfNull(publicKeys);
        _keys = [.. publicKeys.Select(Load)];
    }

    /// <summary>Whether this verifier trusts any key, so a broker can update itself at all.</summary>
    public bool HasKeys => _keys.Length > 0;

    /// <summary>
    /// Checks a manifest and its signature for the update from <paramref name="runningVersion"/> to
    /// <paramref name="expectedVersion"/> (null for "whatever is newest", as the daily check asks), and that it lists
    /// <paramref name="fileName"/>. The file itself is checked afterwards with <see cref="CheckFileAsync"/>.
    /// </summary>
    public ReleaseCheck CheckManifest(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> signature, string? expectedVersion, string? runningVersion, string fileName)
    {
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        if (_keys.Length == 0)
        {
            return ReleaseCheck.NoKeys;
        }

        if (manifest.Length is 0 or > MaxManifestBytes || signature.Length is 0 or > MaxSignatureBytes)
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.TooLarge, "the release's manifest or signature has the wrong size");
        }

        // The signature is checked on the exact bytes before anything reads them.
        string? keyId = null;
        foreach (var (key, id) in _keys)
        {
            if (key.VerifyData(manifest, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                keyId = id;
                break;
            }
        }

        if (keyId is null)
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.BadSignature, "the release's manifest isn't signed by a SHIP release key");
        }

        ReleaseManifest? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<ReleaseManifest>(manifest, ManifestJson);
        }
        catch (JsonException)
        {
            parsed = null;
        }

        if (parsed is not { Product: not null, Repository: not null, Version: not null, Commit: not null, Files: not null })
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.Unreadable, "the release's manifest can't be read");
        }

        if (!string.Equals(parsed.Product, ReleaseKeys.Product, StringComparison.Ordinal))
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.WrongProduct, "the manifest is for another product");
        }

        if (!string.Equals(parsed.Repository, ReleaseKeys.Repository, StringComparison.Ordinal))
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.WrongRepository, "the manifest is for another repository");
        }

        if (!ReleaseVersion.IsValid(parsed.Version) || (expectedVersion is not null && !string.Equals(parsed.Version, expectedVersion, StringComparison.Ordinal)))
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.WrongVersion, "the manifest is for another version than the one asked for");
        }

        if (CheckNewer(parsed.Version, runningVersion) is { } refusal)
        {
            return refusal;
        }

        if (!parsed.Files.TryGetValue(fileName, out var hash) || !IsSha256(hash))
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.NoFile, $"the release doesn't list {fileName}");
        }

        return new ReleaseCheck(new VerifiedManifest(parsed, keyId), ReleaseRefusal.None, "verified");
    }

    /// <summary>
    /// Whether <paramref name="candidate"/> may replace <paramref name="runningVersion"/>: strictly newer, and a prerelease
    /// only for a broker that runs one. Null when it may.
    /// </summary>
    public static ReleaseCheck? CheckNewer(string candidate, string? runningVersion)
    {
        var running = ReleaseVersion.FromInformational(runningVersion);
        if (running is null || !ReleaseVersion.TryCompare(candidate, running, out var order))
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.NotNewer, "the running broker's version isn't known, so it can't tell whether this one is newer");
        }

        if (order <= 0)
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.NotNewer, $"{candidate} isn't newer than the running {running}, and SHIP never goes back");
        }

        if (ReleaseVersion.IsPrerelease(candidate) && !ReleaseVersion.IsPrerelease(running))
        {
            return ReleaseCheck.Refuse(ReleaseRefusal.Prerelease, $"{candidate} is a prerelease, and this broker runs a release");
        }

        return null;
    }

    /// <summary>
    /// Whether <paramref name="file"/> is <paramref name="fileName"/> as <paramref name="verified"/> lists it. Reads at most
    /// <see cref="MaxFileBytes"/> plus one byte. Returns the SHA-256 it found, lowercase hex.
    /// </summary>
    public static async Task<(bool Matches, string Sha256)> CheckFileAsync(VerifiedManifest verified, string fileName, Stream file, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(verified);
        ArgumentNullException.ThrowIfNull(file);
        if (!verified.Manifest.Files.TryGetValue(fileName, out var expected) || !IsSha256(expected))
        {
            return (false, "");
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = await file.ReadAsync(buffer, cancellationToken)) > 0)
        {
            total += read;
            if (total > MaxFileBytes)
            {
                return (false, "");
            }

            hash.AppendData(buffer, 0, read);
        }

        var actual = hash.GetHashAndReset();
        return (MatchesHash(verified, fileName, actual), Convert.ToHexStringLower(actual));
    }

    /// <summary>Whether <paramref name="sha256"/> is the hash <paramref name="verified"/> lists for <paramref name="fileName"/>.</summary>
    public static bool MatchesHash(VerifiedManifest verified, string fileName, ReadOnlySpan<byte> sha256)
    {
        ArgumentNullException.ThrowIfNull(verified);
        return verified.Manifest.Files.TryGetValue(fileName, out var expected) && IsSha256(expected) &&
            CryptographicOperations.FixedTimeEquals(sha256, Convert.FromHexString(expected));
    }

    /// <summary>A short, stable name for a public key: the first 16 hex digits of the SHA-256 of its SubjectPublicKeyInfo.</summary>
    public static string KeyId(ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()))[..16];
    }

    private static (ECDsa, string) Load(string pem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pem);
        if (pem.Contains("PRIVATE", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Only the public half of a release key is ever pinned.", nameof(pem));
        }

        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(pem);
            // A P-256 SubjectPublicKeyInfo is always this header and the 65-byte point. Comparing bytes avoids curve names,
            // which Windows and OpenSSL report differently.
            var info = key.ExportSubjectPublicKeyInfo();
            if (info.Length != P256InfoHeader.Length + 65 || !info.AsSpan(0, P256InfoHeader.Length).SequenceEqual(P256InfoHeader))
            {
                throw new ArgumentException("A release key must be an ECDSA P-256 public key.", nameof(pem));
            }

            return (key, KeyId(key));
        }
        catch (CryptographicException ex)
        {
            key.Dispose();
            throw new ArgumentException("A release key must be an ECDSA P-256 public key in PEM.", nameof(pem), ex);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    // SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING (66 bytes: no unused bits, then the point) }
    private static readonly byte[] P256InfoHeader = Convert.FromHexString("3059301306072a8648ce3d020106082a8648ce3d030107034200");

    private static bool IsSha256(string? hash) => hash is { Length: 64 } && hash.All(char.IsAsciiHexDigit);
}
