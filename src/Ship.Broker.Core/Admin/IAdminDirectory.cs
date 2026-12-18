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

    Task<AdminUserSearchResult> SearchUsersAsync(DirectoryAccount admin, AdminUserSearch search, CancellationToken cancellationToken);

    /// <summary>The user's details as <paramref name="admin"/> can read them, or null when there's no such user (or it's hidden).</summary>
    Task<AdminUserDetails?> GetUserAsync(DirectoryAccount admin, AdminTarget target, CancellationToken cancellationToken);

    Task<AdminChangeOutcome> ResetPasswordAsync(
        DirectoryAccount admin, Guid user, string newPassword, bool mustChangeAtNextSignIn, bool unlock, CancellationToken cancellationToken);

    Task<AdminChangeOutcome> UnlockAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken);

    Task<AdminChangeOutcome> SetEnabledAsync(DirectoryAccount admin, Guid user, bool enabled, CancellationToken cancellationToken);
}
