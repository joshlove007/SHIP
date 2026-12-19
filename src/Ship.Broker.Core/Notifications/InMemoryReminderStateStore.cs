namespace Ship.Broker.Core.Notifications;

/// <summary>Keeps the reminder state in memory, for tests and hosts without a data folder.</summary>
public sealed class InMemoryReminderStateStore : IReminderStateStore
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
