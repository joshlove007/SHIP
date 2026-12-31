using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ship.Broker.Core.Updates;

namespace Ship.Tests.Updates;

/// <summary>Throwaway release keys and manifests, signed the way the release workflow signs them (DER, SHA-256).</summary>
internal sealed class ReleaseSigning : IDisposable
{
    public static readonly byte[] Exe = Encoding.ASCII.GetBytes("pretend this is ship-broker.exe");
    public static readonly byte[] LinuxX64 = Encoding.ASCII.GetBytes("pretend this is ship-broker-linux-x64");

    public ECDsa Key { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public string PublicPem => Key.ExportSubjectPublicKeyInfoPem();

    public static string Sha256(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static byte[] Manifest(
        string version = "1.6.0", string product = "ship-broker", string repository = ReleaseKeys.Repository, IDictionary<string, string>? files = null) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            product,
            repository,
            version,
            commit = "0123456789abcdef0123456789abcdef01234567",
            files = files ?? new Dictionary<string, string>
            {
                ["ship-broker.exe"] = Sha256(Exe),
                ["ship-broker-linux-x64"] = Sha256(LinuxX64),
            },
        });

    public byte[] Sign(byte[] manifest) => Key.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    public void Dispose() => Key.Dispose();
}
