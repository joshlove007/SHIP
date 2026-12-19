using System.Security.Cryptography;
using Ship.Broker.Core.SecureAccount;

namespace Ship.Broker;

/// <summary>
/// The key for "Wasn't me" links (<see cref="ISecureLinkKey"/>): 32 random bytes created on first use and kept in
/// <c>secure-link-key.bin</c> in the broker's data folder (<see cref="ProtectedFile"/>), so links in emails keep working
/// across restarts. If the file is lost, links already sent stop working; nothing else depends on it.
/// </summary>
internal sealed class SecureLinkKeyFile : ISecureLinkKey
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "secure-link-key.bin");

    private static readonly byte[] Entropy = "SHIP Broker secure link key v1"u8.ToArray();

    private readonly Lock _gate = new();
    private byte[]? _value;

    // Under a lock, so two first requests can't each create a key; a failure isn't remembered, so the next request retries.
    public ReadOnlyMemory<byte> Value
    {
        get
        {
            lock (_gate)
            {
                return _value ??= LoadOrCreate();
            }
        }
    }

    private static byte[] LoadOrCreate()
    {
        if (ProtectedFile.Load(DefaultPath, Entropy) is { Length: 32 } existing)
        {
            return existing;
        }

        if (File.Exists(DefaultPath))
        {
            throw new InvalidOperationException($"{DefaultPath} is damaged. Delete it to create a new one; \"Wasn't me\" links already sent stop working.");
        }

        var key = RandomNumberGenerator.GetBytes(32);
        ProtectedFile.Save(DefaultPath, key, Entropy);
        return key;
    }
}
