namespace Ship.Broker.Core.Hygiene;

/// <summary>Keeps the cleanup state in memory, for tests and hosts without a data folder.</summary>
public sealed class InMemoryCleanupStore : ICleanupStore
{
    private readonly Lock _gate = new();
    private string? _text;

    public string? Read()
    {
        lock (_gate)
        {
            return _text;
        }
    }

    public void Write(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        lock (_gate)
        {
            _text = text;
        }
    }
}
