using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Adding a user to a group can take away their right to change their password (the group is denied it on their account),
/// and a user who must change it at next sign-in then can't sign in at all. Before an add, the users among the members are
/// locked (like resets and the Account tab, so must change can't be set meanwhile) and the ones who must change it (or whose
/// pwdLastSet can't be read) and may change it now are noted; after the add, any of those who may no longer change it are
/// reported, so the add is taken back for them. Groups added as members aren't followed into.
/// </summary>
public sealed class MustChangeMembers(IAdminAccountDirectory accounts, AdminObjects objects, AdminAccountLocks locks)
{
    /// <summary>Locks the users (objectGUIDs) about to be added and notes the ones to check after the add.</summary>
    public async Task<Watch> WatchAsync(DirectoryAccount admin, IEnumerable<Guid> users, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(users);
        var held = new List<IDisposable>();
        var watched = new List<AdminObjectState>();
        try
        {
            // Always in the same order, so two adds can't each hold a lock the other waits for.
            foreach (var user in users.Distinct().Order())
            {
                held.Add(await locks.EnterAsync(user, cancellationToken));
                if (await objects.ReadAsync(admin, AdminTarget.FromGuid(user), cancellationToken) is not { } fresh ||
                    fresh.Details.Summary.Kind != AdminObjectKind.User || fresh.Entry.Number("pwdLastSet") is not (null or 0))
                {
                    continue;
                }

                if (await PasswordChangeAllowed.MayChangeAsync(accounts, admin, user, cancellationToken) == true)
                {
                    watched.Add(fresh);
                }
            }
        }
        catch
        {
            held.ForEach(item => item.Dispose());
            throw;
        }

        return new Watch(accounts, admin, held, watched);
    }

    /// <summary>The users being watched, with their locks held until disposed.</summary>
    public sealed class Watch(IAdminAccountDirectory accounts, DirectoryAccount admin, List<IDisposable> held, List<AdminObjectState> watched) : IDisposable
    {
        /// <summary>
        /// The watched users who may no longer change their password, with whether that's certain (Denied) or SHIP can't tell.
        /// They stop being watched, so a later add doesn't blame its group for what this one did. Finishes even if the portal
        /// goes away.
        /// </summary>
        public async Task<IReadOnlyList<(AdminObjectState User, bool Denied)>> StrandedAsync()
        {
            var stranded = new List<(AdminObjectState, bool)>();
            foreach (var member in watched.ToList())
            {
                if (await PasswordChangeAllowed.MayChangeAsync(accounts, admin, member.Id, CancellationToken.None) is not true and var may)
                {
                    stranded.Add((member, may == false));
                    watched.Remove(member);
                }
            }

            return stranded;
        }

        public void Dispose() => held.ForEach(item => item.Dispose());
    }
}
