using Ship.Broker.Core;
using Ship.Broker.Core.Admin;

namespace Ship.Tests.Broker;

// "User cannot change password" on a user's Account tab, kept per user the way Active Directory keeps it in the permissions.
internal sealed partial class FakeDirectory : IAdminAccountDirectory
{
    /// <summary>Users whose permissions deny them changing their password. Others may.</summary>
    public HashSet<Guid> CannotChangePassword { get; } = [];

    /// <summary>Users whose permissions the admin can't read.</summary>
    public HashSet<Guid> PermissionsUnreadable { get; } = [];

    /// <summary>When set, the next change of permissions returns this instead of being applied.</summary>
    public AdminChangeOutcome? NextPermissionsOutcome { get; set; }

    public Task<bool?> ReadCannotChangePasswordAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) =>
        Task.FromResult<bool?>(PermissionsUnreadable.Contains(user) ? null : CannotChangePassword.Contains(user));

    public Task<AdminChangeOutcome> SetCannotChangePasswordAsync(DirectoryAccount admin, Guid user, bool cannotChange, CancellationToken cancellationToken)
    {
        AdminCalls.Add($"permissions {user} cannot change password {(cannotChange ? "on" : "off")} by {admin.SamAccountName}");
        if (NextPermissionsOutcome is { } forced)
        {
            NextPermissionsOutcome = null;
            return Task.FromResult(forced);
        }

        if (cannotChange)
        {
            CannotChangePassword.Add(user);
        }
        else
        {
            CannotChangePassword.Remove(user);
        }

        return Task.FromResult(AdminChangeOutcome.Done);
    }
}
