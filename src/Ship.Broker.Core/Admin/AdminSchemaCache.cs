namespace Ship.Broker.Core.Admin;

/// <summary>
/// The directory schema, read once and kept for an hour: it's the same for every admin and rarely changes, and reading it
/// (well over a thousand attribute definitions) on every attribute sheet would make the editor slow.
/// </summary>
public sealed class AdminSchemaCache(IAdminObjectDirectory directory, TimeProvider timeProvider) : IDisposable
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(1);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private volatile Snapshot? _current;

    /// <summary>The schema, read as <paramref name="admin"/> when there's no current copy. Schema objects are readable by every authenticated user.</summary>
    public async Task<DirectorySchema> GetAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        if (Fresh() is { } schema)
        {
            return schema;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (Fresh() is { } again)
            {
                return again;
            }

            var read = await directory.ReadSchemaAsync(admin, cancellationToken);
            if (read.ClassCount > 0)
            {
                // An empty read (nothing readable) isn't kept for an hour.
                _current = new Snapshot(read, timeProvider.GetUtcNow());
            }

            return read;
        }
        finally
        {
            _gate.Release();
        }

        DirectorySchema? Fresh() => _current is { } current && timeProvider.GetUtcNow() - current.Read < Lifetime ? current.Schema : null;
    }

    public void Dispose() => _gate.Dispose();

    private sealed record Snapshot(DirectorySchema Schema, DateTimeOffset Read);
}
