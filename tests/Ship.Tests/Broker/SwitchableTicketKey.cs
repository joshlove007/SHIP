using Ship.Broker.Core.Sessions;

namespace Ship.Tests.Broker;

/// <summary>A ticket key a test can make unreadable, as <see cref="TicketKeyFile"/> is when its file can't be opened at start.</summary>
internal sealed class SwitchableTicketKey : ITicketKey
{
    private readonly EphemeralTicketKey _key = new();

    public bool Unavailable { get; set; }

    public TicketKeys Keys => Unavailable ? throw new InvalidOperationException("The session ticket key file can't be read.") : _key.Keys;
}
