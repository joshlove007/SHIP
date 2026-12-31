using System.Security.Cryptography;
using Ship.Broker.Core.Authenticator;

namespace Ship.Broker;

/// <summary>
/// The key for authenticators (<see cref="IAuthenticatorKey"/>): 32 random bytes created on first use and kept in
/// <c>authenticator-key.bin</c> in the broker's data folder (<see cref="ProtectedFile"/>). It is bound to this DC: if the file
/// is lost (or the folder is discarded as untrusted), authenticators saved by SHIP stop working and admins reset them.
/// </summary>
internal sealed class AuthenticatorKeyFile : IAuthenticatorKey
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "authenticator-key.bin");

    private static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes(Ship.Broker.Core.Backup.DpapiBackupFolder.AuthenticatorKeyEntropy);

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

    public AuthenticatorKeyStatus Status =>
        new(true, File.Exists(DefaultPath) ? new DateTimeOffset(File.GetCreationTimeUtc(DefaultPath), TimeSpan.Zero) : null);

    private static byte[] LoadOrCreate()
    {
        if (ProtectedFile.Load(DefaultPath, Entropy) is { Length: 32 } existing)
        {
            return existing;
        }

        if (File.Exists(DefaultPath))
        {
            throw new InvalidOperationException($"{DefaultPath} is damaged. Delete it to create a new one; users will have to set up their authenticator apps again.");
        }

        var key = RandomNumberGenerator.GetBytes(32);
        ProtectedFile.Save(DefaultPath, key, Entropy);
        return key;
    }
}
