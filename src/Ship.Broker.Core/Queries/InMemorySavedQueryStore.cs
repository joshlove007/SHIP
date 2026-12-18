namespace Ship.Broker.Core.Queries;

/// <summary>Saved queries kept in memory, for tests and wherever the host keeps no file (they're gone after a restart).</summary>
public sealed class InMemorySavedQueryStore : ISavedQueryStore
{
    private volatile string? _text;

    public Task<string?> ReadAsync(CancellationToken cancellationToken) => Task.FromResult(_text);

    public Task WriteAsync(string text, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(text);
        _text = text;
        return Task.CompletedTask;
    }
}
