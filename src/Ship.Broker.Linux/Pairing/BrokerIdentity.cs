using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Ship.Broker.Linux.Pairing;

/// <summary>
/// The broker's client certificate for the channel: a self-signed P-256 certificate and its key in <c>identity.pfx</c> in the
/// data folder (mode 0600), the Linux counterpart of the Windows broker's non-exportable machine key. There is no key store here
/// to hold a key nobody can copy, so what keeps the key to the broker is the folder's permissions; anyone who can read the
/// folder could pose as this broker to the portal. The portal pins the certificate when the broker pairs, and pairing again
/// (a new code from the setup page) replaces it.
/// </summary>
internal sealed class BrokerIdentity(BrokerFolder folder)
{
    public string Path => folder.In("identity.pfx");

    /// <summary>The certificate with this thumbprint, or null when there's no identity file, it isn't that certificate, or it has no key.</summary>
    public X509Certificate2? Find(string thumbprint)
    {
        if (!File.Exists(Path))
        {
            return null;
        }

        var certificate = Load();
        if (certificate.HasPrivateKey && string.Equals(certificate.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            return certificate;
        }

        certificate.Dispose();
        return null;
    }

    /// <summary>
    /// The broker's certificate, made on first use. It is saved before it's ever presented, so a pairing that succeeded on the
    /// portal but lost its reply can be retried with the same (already trusted) certificate.
    /// </summary>
    public X509Certificate2 GetOrCreate()
    {
        if (File.Exists(Path))
        {
            return Load();
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN=SHIP Broker {Environment.MachineName}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], critical: false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        var now = DateTimeOffset.UtcNow;
        using var created = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(20));
        var pfx = created.Export(X509ContentType.Pkcs12);
        try
        {
            PrivateFiles.Replace(Path, pfx);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }

        return Load();
    }

    // Ephemeral on Linux: the key lives in memory for this process and nothing is added to a user's key store. Windows' TLS
    // needs a key it can reach, so it takes the default (this is only for development and tests there).
    private X509Certificate2 Load() => X509CertificateLoader.LoadPkcs12FromFile(
        Path, password: null, OperatingSystem.IsWindows() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
}
