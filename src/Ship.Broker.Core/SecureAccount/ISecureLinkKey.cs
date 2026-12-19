namespace Ship.Broker.Core.SecureAccount;

/// <summary>
/// The key "Wasn't me" links are encrypted and authenticated with. Only the broker has it; the host keeps it across restarts
/// so links in emails keep working for their lifetime.
/// </summary>
public interface ISecureLinkKey
{
    ReadOnlyMemory<byte> Value { get; }
}
