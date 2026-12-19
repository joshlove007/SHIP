namespace Ship.Broker.Core.Operations;

/// <summary>
/// The broker's one lock for changes SHIP makes to the directory: every <see cref="IDirectoryWriteOperation"/> (all admin
/// console changes, bulk actions, registration and saving or resetting Settings) runs whole while holding it, from its
/// first read to its last write. So each one reads, checks and writes on a directory no other SHIP change is changing at the
/// same moment, whoever made it: two admins' removals, a rename and a name check, a creation and a tree delete, or a change
/// to <c>Admin:Group</c> and a change to that group can't each pass checks made before the other. Reads don't take it.
/// </summary>
/// <remarks>
/// It's the only lock SHIP takes for directory changes, so there is no order to keep; the Settings service's own lock for
/// its file comes after it. Changes made outside SHIP (ADUC, scripts, another broker) aren't covered: the checks read the
/// directory again under the lock, so they see whatever was there by then. A request that waits longer than
/// <see cref="Wait"/> is refused as busy rather than queued.
/// </remarks>
public sealed class DirectoryWriteLock(TimeSpan wait) : IDisposable
{
    /// <summary>How long a change waits for the one before it to finish.</summary>
    public static readonly TimeSpan DefaultWait = TimeSpan.FromSeconds(30);

    private readonly SemaphoreSlim _gate = new(1, 1);

    public DirectoryWriteLock()
        : this(DefaultWait)
    {
    }

    public TimeSpan Wait { get; } = wait;

    /// <summary>
    /// Waits up to <see cref="Wait"/>, and never more than <paramref name="atMost"/>, for the lock; null when it's still held
    /// then. Dispose the result to let the next change in.
    /// </summary>
    public async Task<IDisposable?> TryEnterAsync(TimeSpan atMost, CancellationToken cancellationToken)
    {
        var wait = atMost < Wait ? atMost : Wait;
        return await _gate.WaitAsync(wait > TimeSpan.Zero ? wait : TimeSpan.Zero, cancellationToken) ? new Lease(_gate) : null;
    }

    public void Dispose() => _gate.Dispose();

    private sealed class Lease(SemaphoreSlim gate) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                gate.Release();
            }
        }
    }
}
