using System.Security.Cryptography;

namespace Ship.Broker.Core.Sessions;

/// <summary>
/// A key that lives only in the broker's memory, so nothing about sessions is stored on the DC. Restarting the broker
/// signs everyone out, which is acceptable for something that restarts with the DC.
/// </summary>
public sealed class EphemeralTicketKey : ITicketKey
{
    public ReadOnlyMemory<byte> Value { get; } = RandomNumberGenerator.GetBytes(32);
}
