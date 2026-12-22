using System.Security.Cryptography;

namespace Ship.Broker.Core.Sessions;

/// <summary>
/// A key that lives only in the broker's memory, so nothing about sessions is stored: restarting the broker signs everyone
/// out. Used when the host keeps no key file, or when the policy says <c>Sessions:PersistentKey</c> is false.
/// </summary>
public sealed class EphemeralTicketKey : ITicketKey
{
    public TicketKeys Keys { get; } = new(RandomNumberGenerator.GetBytes(TicketKeys.KeyLength));
}
