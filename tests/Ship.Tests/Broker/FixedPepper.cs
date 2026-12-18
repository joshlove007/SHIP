using Ship.Broker.Core.Questions;

namespace Ship.Tests.Broker;

/// <summary>A pepper tests can repeat.</summary>
internal sealed class FixedPepper(byte fill) : IAnswerPepper
{
    public ReadOnlyMemory<byte> Value { get; } = Enumerable.Repeat(fill, 32).ToArray();
}
