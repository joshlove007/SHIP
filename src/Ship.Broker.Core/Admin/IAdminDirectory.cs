using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>The directory side of the admin console. Everything except the group check runs as the admin (S4U).</summary>
public interface IAdminDirectory
{
    /// <summary>
    /// Whether <paramref name="account"/> is a member of <paramref name="group"/> (sAMAccountName or DN), including through
    /// nested groups.
    /// </summary>
    Task<bool> IsMemberOfGroupAsync(DirectoryAccount account, string group, CancellationToken cancellationToken);

    /// <summary>
    /// Whether the account with <paramref name="sid"/> (enabled or not) is in <paramref name="group"/> (sAMAccountName or DN),
    /// nested groups and the primary group included, as the directory computes it; null when that can't be read.
    /// </summary>
    Task<bool?> IsSidInGroupAsync(string sid, string group, CancellationToken cancellationToken);

    Task<AdminUserSearchResult> SearchUsersAsync(DirectoryAccount admin, AdminUserSearch search, CancellationToken cancellationToken);

    /// <summary>The user's details as <paramref name="admin"/> can read them, or null when there's no such user (or it's hidden).</summary>
    Task<AdminUserDetails?> GetUserAsync(DirectoryAccount admin, AdminTarget target, CancellationToken cancellationToken);

    /// <summary>
    /// The users among <paramref name="ids"/> (objectGUIDs) that <paramref name="reader"/> can read, in any order; the others are
    /// left out. Active Directory reads them in one search, as the reader (S4U); the default reads them one by one.
    /// </summary>
    async Task<IReadOnlyList<AdminUserDetails>> GetUsersAsync(DirectoryAccount reader, IReadOnlyList<Guid> ids, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ids);
        var found = new List<AdminUserDetails>();
        foreach (var id in ids.Distinct())
        {
            if (await GetUserAsync(reader, AdminTarget.FromGuid(id), cancellationToken) is { } user && user.Summary.Id == id)
            {
                found.Add(user);
            }
        }

        return found;
    }

    Task<AdminChangeOutcome> ResetPasswordAsync(
        DirectoryAccount admin, Guid user, string newPassword, bool mustChangeAtNextSignIn, bool unlock, CancellationToken cancellationToken);

    Task<AdminChangeOutcome> UnlockAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken);

    Task<AdminChangeOutcome> SetEnabledAsync(DirectoryAccount admin, Guid user, bool enabled, CancellationToken cancellationToken);
}
