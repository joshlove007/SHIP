using Ship.Channel;

namespace Ship.Broker.Core.Operations;

/// <summary>
/// The broker's one lock for changes SHIP makes to the directory: every <see cref="IDirectoryWriteOperation"/> (all admin
/// console changes, bulk actions, registration, saving or resetting Settings, and the changes signed-in users make to their
/// own account: My profile, security questions, authenticator) runs whole while holding it, from its first read to its last
/// write. A recovery reset takes it itself once its reset token checks out, a helpdesk set-password link takes it itself
/// before its link is looked at (so a busy broker answers every link alike), leaving out only the wait that makes refusals
/// look alike, and a scheduled stale account cleanup takes it for each account it disables or moves. So each one reads,
/// checks and writes on a directory no other SHIP change is changing at the same moment, whoever made it: two admins'
/// removals, a rename and a name check, a creation and a tree delete, a change to <c>Admin:Group</c> and a change to that
/// group, or an admin making an account protected and a recovery reset of it can't each pass checks made before the other.
/// Reads don't take it.
/// </summary>
/// <remarks>
/// It's the only lock SHIP takes for directory changes, so there is no order to keep; the Settings service's own lock for
/// its file comes after it. Changes made outside SHIP (ADUC, scripts, another broker) aren't covered: the checks read the
/// directory again under the lock, so they see whatever was there by then. Signing in (including the recovery codes and the
/// authenticator set up during it) and changing a password with the current one don't take it: the directory itself checks
/// the password and decides, and anyone could otherwise hold up every change by sending wrong passwords. A request that
/// waits longer than <see cref="Wait"/> is refused as busy rather than queued.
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

    /// <summary>
    /// Waits for the lock on behalf of <paramref name="request"/>: at most half its lifetime (as the portal set it, so clock
    /// skew doesn't stretch it) and never past the last moment the broker still accepts it (its expiry plus the allowed clock
    /// skew, on this clock). Checked again once the lock is held: a request that ran out meanwhile gets null too, so a change
    /// never starts after the portal stopped waiting for it.
    /// </summary>
    public async Task<IDisposable?> TryEnterAsync(BrokerRequest request, TimeProvider time, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(time);
        var lastChance = request.ExpiresAt + ReplayGuard.AllowedClockSkew;
        var half = (request.ExpiresAt - request.IssuedAt) / 2;
        var left = lastChance - time.GetUtcNow();
        var held = await TryEnterAsync(left < half ? left : half, cancellationToken);
        if (held is not null && time.GetUtcNow() >= lastChance)
        {
            held.Dispose();
            return null;
        }

        return held;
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
