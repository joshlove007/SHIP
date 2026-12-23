using Ship.Broker.Core.Sessions;

namespace Ship.Broker;

/// <summary>
/// The key session tickets are signed with (<see cref="TicketKeyFile"/>): <c>ticket-key.bin</c> in the broker's data folder,
/// encrypted with DPAPI for this machine and readable only by SYSTEM and Administrators (<see cref="ProtectedFile"/>), so
/// restarting or upgrading the broker doesn't sign everyone out. It holds the current key and, after
/// <c>ship-broker sessions rotate-key</c>, the previous one. The reset tokens of Forgot password and registration's email
/// proofs are signed with keys derived from it; which ones were used is kept next to it (<see cref="UsedTokens"/>), so those
/// survive a restart too and still work once.
/// </summary>
internal static class BrokerTicketKey
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "ticket-key.bin");

    private static readonly byte[] Entropy = "SHIP Broker session ticket key v1"u8.ToArray();

    public static TicketKeyFileStorage Storage { get; } = ProtectedFile.Storage(DefaultPath, Entropy);

    /// <summary><c>reset-tokens-used.bin</c> and <c>registration-proofs-used.bin</c> in the data folder.</summary>
    public static UsedTokenStorage UsedTokens { get; } = ProtectedFile.UsedTokens(BrokerDataDirectory.Path, "SHIP Broker used tokens v1"u8.ToArray());
}
