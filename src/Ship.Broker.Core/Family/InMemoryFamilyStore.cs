namespace Ship.Broker.Core.Family;

/// <summary>The state in memory, for tests and hosts that don't keep it.</summary>
public sealed class InMemoryFamilyStore : IFamilyStore
{
    private string? _text;

    public string? Read() => Volatile.Read(ref _text);

    public void Write(string text) => Volatile.Write(ref _text, text);
}
