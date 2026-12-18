using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Ship.Broker;

/// <summary>
/// The broker's client certificate for the channel. The private key is created in the machine key store as
/// non-exportable, so it can be used by the service (LocalSystem) and administrators but never copied off the DC.
/// </summary>
internal static class BrokerIdentity
{
    public static X509Certificate2? Find(string thumbprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
        return matches.FirstOrDefault(certificate => certificate.HasPrivateKey);
    }

    public static string DefaultIdentityPath { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SHIP Broker", "identity.txt");

    /// <summary>
    /// Returns the broker's certificate, creating it on first use. The thumbprint is saved before the certificate is
    /// ever presented, so a pairing that succeeded on the portal but lost its reply can be retried with the same
    /// (already trusted) certificate.
    /// </summary>
    public static X509Certificate2 GetOrCreate(string identityPath)
    {
        if (File.Exists(identityPath) && Find(File.ReadAllText(identityPath).Trim()) is { } existing)
        {
            return existing;
        }

        var created = Create();
        Directory.CreateDirectory(Path.GetDirectoryName(identityPath)!);
        File.WriteAllText(identityPath, created.Thumbprint);
        return created;
    }

    private static X509Certificate2 Create()
    {
        var keyName = $"SHIP Broker channel {Guid.NewGuid():N}";
        using var key = CngKey.Create(CngAlgorithm.ECDsaP256, keyName, new CngKeyCreationParameters
        {
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
        });
        using var ecdsa = new ECDsaCng(key);

        var request = new CertificateRequest($"CN=SHIP Broker {Environment.MachineName}", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], critical: false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        var now = DateTimeOffset.UtcNow;
        var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(20));
        certificate.FriendlyName = "SHIP Broker channel";

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(certificate);
        return certificate;
    }
}
