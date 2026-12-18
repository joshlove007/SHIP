namespace Ship.Broker.Core.Admin;

/// <summary>
/// One change at a time to an account's password state (pwdLastSet, userAccountControl and the "cannot change password"
/// permissions) from this broker: the Account tab, the All attributes tab and password resets each hold the account's lock
/// while they read, check and write, so two saves that are fine alone (one sets "must change", the other "cannot change")
/// can't both pass checks made on the old state. Changes made outside SHIP at the same moment aren't covered.
/// </summary>
/// <remarks>
/// Three kinds of lock, always taken in this order (and the Settings service's own after them all), so two requests never
/// wait on each other: the one admin-group lock (<see cref="EnterAdminGroupAsync"/>, for anything that could change which
/// group <c>Admin:Group</c> names or whether it still finds it, whoever does it), then an admin's routes lock, then an
/// account's lock.
/// </remarks>
public sealed class AdminAccountLocks
{
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Waits for the account's lock; dispose the result to let the next change in.</summary>
    public Task<IDisposable> EnterAsync(Guid account, CancellationToken cancellationToken) => EnterAsync("account:" + account.ToString("D"), cancellationToken);

    /// <summary>
    /// Waits for the lock on the routes that make <paramref name="admin"/> an admin (<see cref="AdminGroupRoutes"/>), so two of
    /// their own removals can't each leave the other's route as the one that remains.
    /// </summary>
    public Task<IDisposable> EnterRoutesAsync(AdminSession admin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return EnterAsync("routes:" + admin.Account.Sid, cancellationToken);
    }

    /// <summary>
    /// Waits for the one admin-group lock, then <paramref name="admin"/>'s routes lock: for saving the Admin section of
    /// Settings, for renaming or deleting groups and OUs, for every move, or changing a group's sAMAccountName or groupType, so
    /// that no admin's change can leave <c>Admin:Group</c> naming a group another admin just renamed, moved or deleted.
    /// </summary>
    public async Task<IDisposable> EnterAdminGroupAsync(AdminSession admin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var group = await EnterAsync("admin-group", cancellationToken);
        try
        {
            return new Both(group, await EnterRoutesAsync(admin, cancellationToken));
        }
        catch
        {
            group.Dispose();
            throw;
        }
    }

    private sealed class Both(IDisposable outer, IDisposable inner) : IDisposable
    {
        public void Dispose()
        {
            inner.Dispose();
            outer.Dispose();
        }
    }

    private async Task<IDisposable> EnterAsync(string key, CancellationToken cancellationToken)
    {
        var account = key;
        Entry entry;
        lock (_entries)
        {
            if (!_entries.TryGetValue(account, out var found))
            {
                found = new Entry();
                _entries[account] = found;
            }

            found.Users++;
            entry = found;
        }

        try
        {
            await entry.Gate.WaitAsync(cancellationToken);
        }
        catch
        {
            Leave(account, entry, held: false);
            throw;
        }

        return new Lease(this, account, entry);
    }

    private void Leave(string account, Entry entry, bool held)
    {
        lock (_entries)
        {
            if (held)
            {
                entry.Gate.Release();
            }

            if (--entry.Users == 0)
            {
                _entries.Remove(account);
                entry.Gate.Dispose();
            }
        }
    }

    private sealed class Entry
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);

        public int Users { get; set; }
    }

    private sealed class Lease(AdminAccountLocks owner, string account, Entry entry) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                owner.Leave(account, entry, held: true);
            }
        }
    }
}
