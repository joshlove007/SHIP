namespace Ship.Broker.Core.Questions;

/// <summary>A stored answer that can tell whether a typed answer matches it, without ever holding the answer itself.</summary>
public abstract class StoredAnswer
{
    /// <summary>The format's name, for the event log (for example PBKDF2_SHA512 or ship1).</summary>
    public abstract string Format { get; }

    /// <summary>False for formats SHIP can't check; such answers never match.</summary>
    public abstract bool IsSupported { get; }

    /// <summary>Whether <paramref name="answer"/>, as the user typed it, is the stored answer. Compares in constant time.</summary>
    public abstract bool Matches(string answer, IAnswerPepper pepper);
}
