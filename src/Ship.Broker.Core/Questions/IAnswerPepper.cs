namespace Ship.Broker.Core.Questions;

/// <summary>
/// A secret only the broker holds, mixed into every answer SHIP stores (<see cref="ShipResponseSet"/>), so stored answers
/// can't be guessed offline by someone who can read them. On a DC it is a DPAPI-protected file; losing it means users
/// have to set up their answers again.
/// </summary>
public interface IAnswerPepper
{
    ReadOnlyMemory<byte> Value { get; }

    /// <summary>For Settings. Reading it never creates the pepper.</summary>
    AnswerPepperStatus Status => new(false, null);
}
