using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Ship.Channel;

namespace Ship.Portal.Broker;

/// <summary>
/// The portal's own TLS certificate for the broker channel. Self-signed: the broker trusts it by fingerprint, which
/// travels in the enrollment token. Stored in the private keys directory.
/// </summary>
internal sealed class PortalChannelIdentity
{
    private const string FileName = "channel.pfx";

    // Windows SChannel can't use ephemeral keys for TLS; elsewhere keep the key out of any key store.
    private static readonly X509KeyStorageFlags KeyFlags = OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.EphemeralKeySet;

    private PortalChannelIdentity(X509Certificate2 certificate)
    {
        Certificate = certificate;
        Fingerprint = CertificateFingerprint.Of(certificate);
    }

    public X509Certificate2 Certificate { get; }

    public string Fingerprint { get; }

    public static PortalChannelIdentity LoadOrCreate(DirectoryInfo keysDirectory)
    {
        ArgumentNullException.ThrowIfNull(keysDirectory);
        var path = Path.Combine(keysDirectory.FullName, FileName);
        if (File.Exists(path))
        {
            return new PortalChannelIdentity(X509CertificateLoader.LoadPkcs12FromFile(path, password: null, KeyFlags));
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=SHIP portal channel", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        var now = DateTimeOffset.UtcNow;
        using var created = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(20));
        var pfx = created.Export(X509ContentType.Pkcs12);

        var temp = path + ".tmp";
        File.WriteAllBytes(temp, pfx);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        File.Move(temp, path, overwrite: false);
        return new PortalChannelIdentity(X509CertificateLoader.LoadPkcs12(pfx, password: null, KeyFlags));
    }
}
