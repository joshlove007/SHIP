using System.Security.Cryptography;
using Ship.Broker.Core.SecureAccount;
using Ship.Ldap;

namespace Ship.Portal.DirectLdap;

/// <summary>
/// The key for "Wasn't me" links in direct LDAP mode (<see cref="ISecureLinkKey"/>): 32 random bytes created on first use in
/// <c>secure-link-key.bin</c> in the portal's key folder, readable only by the app. Losing it only means links already sent
/// stop working.
/// </summary>
internal sealed class SecureLinkKeyFile(string keysPath) : ISecureLinkKey
{
    private readonly string _path = Path.Combine(keysPath, "secure-link-key.bin");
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

    private byte[] LoadOrCreate()
    {
        if (File.Exists(_path))
        {
            var existing = File.ReadAllBytes(_path);
            return existing.Length == 32
                ? existing
                : throw new InvalidOperationException($"{_path} is damaged. Delete it to create a new one; \"Wasn't me\" links already sent stop working.");
        }

        var key = RandomNumberGenerator.GetBytes(32);
        using (var stream = PrivateFile.Create(_path))
        {
            stream.Write(key);
        }

        return key;
    }
}
