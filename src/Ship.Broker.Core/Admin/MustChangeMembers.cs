using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Changing a user's groups can take away their right to change their password: an add can bring in a deny (the group is
/// denied it on their account), and a removal can take away the only allow (the group is what's allowed it). A user who must
/// change it at next sign-in then can't sign in at all. Before the change (under the directory write lock, like resets and
/// the Account tab, so must change can't be set meanwhile), the users among the members who must change it (or whose
/// pwdLastSet can't be read) are noted with whether they may change it now; after the change, any who may no longer change
/// it are reported, so the change is taken back for them. One SHIP couldn't tell about before is only reported when it's now
/// certainly denied. Groups added or removed as members aren't followed into.
/// </summary>
public sealed class MustChangeMembers(IAdminAccountDirectory accounts, AdminObjects objects)
{
    /// <summary>Notes the users (objectGUIDs) about to be added or removed that are to be checked after the change.</summary>
    public async Task<Watch> WatchAsync(DirectoryAccount admin, IEnumerable<Guid> users, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(users);
        var watched = new List<(AdminObjectState User, bool Allowed)>();
        foreach (var user in users.Distinct())
        {
            if (await objects.ReadAsync(admin, AdminTarget.FromGuid(user), cancellationToken) is not { } fresh ||
                fresh.Details.Summary.Kind != AdminObjectKind.User || fresh.Entry.Number("pwdLastSet") is not (null or 0))
            {
                continue;
            }

            // Already denied: the change can't make that worse.
            if (await PasswordChangeAllowed.MayChangeAsync(accounts, admin, user, cancellationToken) is not false and var may)
            {
                watched.Add((fresh, may == true));
            }
        }

        return new Watch(accounts, admin, watched);
    }

    /// <summary>The users being watched, with whether they were known to be allowed to change their password.</summary>
    public sealed class Watch(IAdminAccountDirectory accounts, DirectoryAccount admin, List<(AdminObjectState User, bool Allowed)> watched)
    {
        /// <summary>
        /// The watched users who may no longer change their password, with whether that's certain (Denied) or SHIP can't tell
        /// (only for those known to be allowed before), and whether they were known to be allowed before (WasAllowed: when
        /// not, the deny may have been there all along). After an add they stop being watched, so a later add doesn't blame
        /// its group for what this one did. After a removal only the users it removed (<paramref name="removed"/>) are
        /// checked, and they stay watched: they're put back, and a later group's removal can strand them again. Finishes even
        /// if the portal goes away.
        /// </summary>
        public async Task<IReadOnlyList<(AdminObjectState User, bool Denied, bool WasAllowed)>> StrandedAsync(IReadOnlyCollection<Guid>? removed = null)
        {
            var stranded = new List<(AdminObjectState, bool, bool)>();
            foreach (var item in watched.Where(item => removed is null || removed.Contains(item.User.Id)).ToList())
            {
                var may = await PasswordChangeAllowed.MayChangeAsync(accounts, admin, item.User.Id, CancellationToken.None);
                if (item.Allowed ? may != true : may == false)
                {
                    stranded.Add((item.User, may == false, item.Allowed));
                    if (removed is null)
                    {
                        watched.Remove(item);
                    }
                }
            }

            return stranded;
        }
    }
}