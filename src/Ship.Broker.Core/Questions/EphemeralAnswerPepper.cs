using System.Security.Cryptography;

namespace Ship.Broker.Core.Questions;

/// <summary>A pepper that lives only in memory, for hosts without a place to keep one (tests). Answers saved with it stop working on restart.</summary>
public sealed class EphemeralAnswerPepper : IAnswerPepper
{
    public ReadOnlyMemory<byte> Value { get; } = RandomNumberGenerator.GetBytes(32);
}
