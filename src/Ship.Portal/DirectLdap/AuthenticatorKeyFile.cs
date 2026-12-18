using System.Security.Cryptography;
using Ship.Broker.Core.Authenticator;
using Ship.Ldap;

namespace Ship.Portal.DirectLdap;

/// <summary>
/// The authenticator key in direct LDAP mode (<see cref="IAuthenticatorKey"/>): 32 random bytes created on first use in
/// <c>authenticator-key.bin</c> in the portal's key folder, readable only by the app. Losing it means users set up their
/// authenticator apps again (an admin resets them).
/// </summary>
internal sealed class AuthenticatorKeyFile(string keysPath) : IAuthenticatorKey
{
    private readonly string _path = Path.Combine(keysPath, "authenticator-key.bin");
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
        new(true, File.Exists(_path) ? new DateTimeOffset(File.GetCreationTimeUtc(_path), TimeSpan.Zero) : null, Ship.Broker.Core.Questions.AnswerPepperStatus.InThePortalsKeyFolder);

    private byte[] LoadOrCreate()
    {
        if (File.Exists(_path))
        {
            var existing = File.ReadAllBytes(_path);
            return existing.Length == 32
                ? existing
                : throw new InvalidOperationException($"{_path} is damaged. Delete it to create a new one; users will have to set up their authenticator apps again.");
        }

        var key = RandomNumberGenerator.GetBytes(32);
        using (var stream = PrivateFile.Create(_path))
        {
            stream.Write(key);
        }

        return key;
    }
}
