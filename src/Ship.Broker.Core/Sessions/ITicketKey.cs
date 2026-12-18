namespace Ship.Broker.Core.Sessions;

/// <summary>The key session tickets (and, derived from it, recovery reset tokens) are signed with. Only the broker has it.</summary>
public interface ITicketKey
{
    ReadOnlyMemory<byte> Value { get; }
}
