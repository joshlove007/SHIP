namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// What the GUIDs in permissions stand for, read once and kept for an hour like the schema (<see cref="Admin.AdminSchemaCache"/>):
/// it's the same for every admin, rarely changes, and is thousands of entries.
/// </summary>
public sealed class AccessNameCache(IAdminDelegationDirectory directory, TimeProvider timeProvider) : IDisposable
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(1);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private volatile Snapshot? _current;

    public async Task<AccessNameCatalog> GetAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        if (Fresh() is { } catalog)
        {
            return catalog;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (Fresh() is { } again)
            {
                return again;
            }

            var read = new AccessNameCatalog(await directory.ReadAccessNamesAsync(admin, cancellationToken));
            if (read.Names.Classes.Count > 0 && read.Names.Attributes.Count > 0)
            {
                // A read that found nothing (nothing readable) isn't kept for an hour.
                _current = new Snapshot(read, timeProvider.GetUtcNow());
            }

            return read;
        }
        finally
        {
            _gate.Release();
        }

        AccessNameCatalog? Fresh() => _current is { } current && timeProvider.GetUtcNow() - current.Read < Lifetime ? current.Catalog : null;
    }

    public void Dispose() => _gate.Dispose();

    private sealed record Snapshot(AccessNameCatalog Catalog, DateTimeOffset Read);
}
