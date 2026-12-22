using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Ship.Portal.Auth;

/// <summary>
/// The certificate the portal proves itself with when it redeems an authorization code at Microsoft (a signed client
/// assertion, <c>private_key_jwt</c>), so no client secret has to exist anywhere. An admin creates it in Settings (never a
/// page load or download: a GET changes nothing) in the private keys directory, which the private key never leaves, then
/// downloads the public certificate and uploads it to the app registration.
/// </summary>
internal sealed class EntraClientCertificate
{
    public const string FileName = "entra-client.pfx";
    public static readonly TimeSpan Validity = TimeSpan.FromDays(3 * 365);
    public static readonly TimeSpan AssertionLifetime = TimeSpan.FromMinutes(5);

    // Windows can't use ephemeral keys everywhere; elsewhere keep the key out of any key store.
    private static readonly X509KeyStorageFlags KeyFlags = OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.EphemeralKeySet;

    private readonly string _path;
    private readonly TimeProvider _timeProvider;
    private readonly Lock _gate = new();
    private X509Certificate2? _certificate;

    public EntraClientCertificate(DirectoryInfo keysDirectory, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(keysDirectory);
        _path = Path.Combine(keysDirectory.FullName, FileName);
        _timeProvider = timeProvider;
    }

    /// <summary>The certificate, or null while there is none yet.</summary>
    public X509Certificate2? Current
    {
        get
        {
            lock (_gate)
            {
                // Not cached on failure, so a problem with /config can be fixed without a restart.
                return _certificate ??= File.Exists(_path) ? Load() : null;
            }
        }
    }

    /// <summary>The certificate, created first when there's none yet (Settings' "Create certificate").</summary>
    public X509Certificate2 Create()
    {
        lock (_gate)
        {
            return _certificate ??= File.Exists(_path) ? Load() : CreateNew();
        }
    }

    /// <summary>The public certificate (DER), to upload to the app registration, or null while there is none.</summary>
    public byte[]? ExportPublicCertificate() => Current?.Export(X509ContentType.Cert);

    /// <summary>The SHA-1 thumbprint, as the Entra admin center shows it under Certificates and secrets, or null while there is none.</summary>
    public string? Thumbprint => Current?.Thumbprint;

    /// <summary>
    /// A client assertion for the token endpoint <paramref name="audience"/>: PS256, identified by the certificate's
    /// SHA-256 thumbprint (<c>x5t#S256</c>), valid for <see cref="AssertionLifetime"/>.
    /// </summary>
    public string CreateClientAssertion(string clientId, string audience)
    {
        var certificate = Current ?? throw new FileNotFoundException(
            "SHIP has no certificate for Sign in with Microsoft yet. Create it in Settings, Sign in with Microsoft, and upload it to the app registration.");
        var now = _timeProvider.GetUtcNow();
        var header = new Dictionary<string, string>
        {
            ["alg"] = "PS256",
            ["typ"] = "JWT",
            ["x5t#S256"] = Base64Url.EncodeToString(SHA256.HashData(certificate.RawData)),
        };
        var payload = new Dictionary<string, object>
        {
            ["aud"] = audience,
            ["iss"] = clientId,
            ["sub"] = clientId,
            ["jti"] = Guid.NewGuid().ToString("D"),
            ["nbf"] = now.ToUnixTimeSeconds(),
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = (now + AssertionLifetime).ToUnixTimeSeconds(),
        };
        var body = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(header)) + "." + Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(payload));
        using var key = certificate.GetRSAPrivateKey() ?? throw new InvalidOperationException("The Entra client certificate has no RSA private key.");
        var signature = key.SignData(Encoding.ASCII.GetBytes(body), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        return body + "." + Base64Url.EncodeToString(signature);
    }

    private X509Certificate2 Load() => X509CertificateLoader.LoadPkcs12FromFile(_path, password: null, KeyFlags);

    private X509Certificate2 CreateNew()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=SHIP portal (sign in with Microsoft)", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        var now = _timeProvider.GetUtcNow();
        using var created = request.CreateSelfSigned(now.AddDays(-1), now + Validity);
        var pfx = created.Export(X509ContentType.Pkcs12);

        var temp = _path + ".tmp";
        File.WriteAllBytes(temp, pfx);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        File.Move(temp, _path, overwrite: false);
        return X509CertificateLoader.LoadPkcs12(pfx, password: null, KeyFlags);
    }
}
