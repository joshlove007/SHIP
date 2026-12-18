using System.Security.Cryptography;

namespace Ship.Broker.Core.Authenticator;

/// <summary>A key that lives only in memory, for hosts without a place to keep one (tests). Authenticators saved with it stop working on restart.</summary>
public sealed class EphemeralAuthenticatorKey : IAuthenticatorKey
{
    public ReadOnlyMemory<byte> Value { get; } = RandomNumberGenerator.GetBytes(32);
}
