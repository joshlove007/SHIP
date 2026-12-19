using System.Security.Cryptography;

namespace Ship.Broker.Core.SecureAccount;

/// <summary>A key in memory only, for hosts that don't keep one: links stop working when the broker restarts.</summary>
public sealed class EphemeralSecureLinkKey : ISecureLinkKey
{
    public ReadOnlyMemory<byte> Value { get; } = RandomNumberGenerator.GetBytes(32);
}
