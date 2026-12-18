namespace Ship.Broker.Core.Admin;

/// <summary>
/// One change at a time per account, for changes that have to agree with each other: "must change password at next
/// sign-in" (a reset, the Account tab, the attribute editor) and "User cannot change password". Each checks the other with a
/// fresh read inside the lock, so two admins can't each pass a check the other's write makes untrue. Renames take the same
/// per-object lock (by objectGUID, for any kind of object), so two can't both pass the check of the names they saw.
/// </summary>
public sealed class AdminAccountLocks
{
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, (SemaphoreSlim Semaphore, int Users)> _locks = [];

    /// <summary>Waits for the account's lock; disposing the result releases it.</summary>
    public async Task<IDisposable> EnterAsync(Guid account, CancellationToken cancellationToken)
    {
        SemaphoreSlim semaphore;
        lock (_gate)
        {
            semaphore = _locks.TryGetValue(account, out var entry) ? entry.Semaphore : new SemaphoreSlim(1, 1);
            _locks[account] = (semaphore, entry.Users + 1);
        }

        try
        {
            await semaphore.WaitAsync(cancellationToken);
        }
        catch
        {
            Leave(account, semaphore, held: false);
            throw;
        }

        return new Held(this, account, semaphore);
    }

    private void Leave(Guid account, SemaphoreSlim semaphore, bool held)
    {
        if (held)
        {
            semaphore.Release();
        }

        lock (_gate)
        {
            var entry = _locks[account];
            if (entry.Users == 1)
            {
                _locks.Remove(account);
                semaphore.Dispose();
            }
            else
            {
                _locks[account] = (semaphore, entry.Users - 1);
            }
        }
    }

    private sealed class Held(AdminAccountLocks owner, Guid account, SemaphoreSlim semaphore) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                owner.Leave(account, semaphore, held: true);
            }
        }
    }
}
