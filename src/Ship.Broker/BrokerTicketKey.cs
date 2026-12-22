using Ship.Broker.Core.Sessions;

namespace Ship.Broker;

/// <summary>
/// The key session tickets are signed with (<see cref="TicketKeyFile"/>): <c>ticket-key.bin</c> in the broker's data folder,
/// encrypted with DPAPI for this machine and readable only by SYSTEM and Administrators (<see cref="ProtectedFile"/>), so
/// restarting or upgrading the broker doesn't sign everyone out. It holds the current key and, after
/// <c>ship-broker sessions rotate-key</c>, the previous one. The reset tokens of Forgot password and registration's email
/// proofs are signed with keys derived from it (and a value that changes at every start, so those still end at a restart).
/// </summary>
internal static class BrokerTicketKey
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "ticket-key.bin");

    private static readonly byte[] Entropy = "SHIP Broker session ticket key v1"u8.ToArray();

    public static TicketKeyFileStorage Storage { get; } = ProtectedFile.Storage(DefaultPath, Entropy);
}
