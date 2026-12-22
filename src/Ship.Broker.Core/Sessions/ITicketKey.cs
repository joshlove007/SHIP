namespace Ship.Broker.Core.Sessions;

/// <summary>
/// The keys session tickets (and, derived from them, recovery reset tokens and registration email proofs) are signed with.
/// Only the broker has them.
/// </summary>
public interface ITicketKey
{
    /// <summary>The keys as they are now. Read them for each ticket: a rotation can change them while the broker runs.</summary>
    /// <exception cref="InvalidOperationException">The keys can't be read (a key file that can't be opened); nothing is signed or accepted.</exception>
    TicketKeys Keys { get; }
}

/// <summary>
/// The key new tickets are signed with, and the one before it (after a rotation), which still verifies the tickets it signed
/// until they expire.
/// </summary>
public sealed class TicketKeys
{
    public const int KeyLength = 32;

    public TicketKeys(ReadOnlyMemory<byte> current, ReadOnlyMemory<byte>? previous = null)
    {
        if (current.Length != KeyLength || previous is { Length: not KeyLength })
        {
            throw new ArgumentException($"Ticket keys are {KeyLength} bytes.");
        }

        Current = current;
        Previous = previous;
    }

    /// <summary>Signs new tickets, and verifies them.</summary>
    public ReadOnlyMemory<byte> Current { get; }

    /// <summary>The key before the last rotation, or null: it only verifies.</summary>
    public ReadOnlyMemory<byte>? Previous { get; }

    /// <summary>Every key that verifies, the current one first.</summary>
    public IEnumerable<ReadOnlyMemory<byte>> Verifying
    {
        get
        {
            yield return Current;
            if (Previous is { } previous)
            {
                yield return previous;
            }
        }
    }
}
