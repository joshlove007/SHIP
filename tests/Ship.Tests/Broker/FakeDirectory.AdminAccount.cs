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

    /// <summary>Users whose permissions read fails with an error (a lost connection, say).</summary>
    public HashSet<Guid> PermissionsReadThrows { get; } = [];

    /// <summary>
    /// Users whose permissions are kept as a real security descriptor, read and changed with the same rules as the broker
    /// (<see cref="ChangePasswordRights"/>). Users not listed use <see cref="CannotChangePassword"/>.
    /// </summary>
    public Dictionary<Guid, byte[]> Descriptors { get; } = [];

    /// <summary>
    /// Someone else writing the user's permissions right after each write SHIP makes (given the descriptor SHIP wrote,
    /// returning what's stored instead), the way another admin's ADUC writes back the DACL it read earlier.
    /// </summary>
    public Func<byte[], byte[]>? AfterPermissionsWrite { get; set; }

    /// <summary>How many times the permissions were written.</summary>
    public int PermissionsWrites { get; private set; }

    /// <summary>When set, the next change of permissions returns this instead of being applied.</summary>
    public AdminChangeOutcome? NextPermissionsOutcome { get; set; }

    /// <summary>Reading permissions throws NotSupportedException, as in direct LDAP mode.</summary>
    public bool PermissionsUnsupported { get; set; }

    public Task<bool?> ReadCannotChangePasswordAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) =>
        PermissionsUnsupported ? throw new NotSupportedException("Direct LDAP mode doesn't read permissions.") :
        PermissionsReadThrows.Contains(user) ? throw new InvalidOperationException("The connection to the DC dropped.") :
        Task.FromResult<bool?>(PermissionsUnreadable.Contains(user) ? null
            : Descriptors.TryGetValue(user, out var descriptor) ? ChangePasswordRights.IsDenied(descriptor, UserSid(user))
            : CannotChangePassword.Contains(user));

    public Task<AdminChangeOutcome> SetCannotChangePasswordAsync(DirectoryAccount admin, Guid user, bool cannotChange, CancellationToken cancellationToken)
    {
        AdminCalls.Add($"permissions {user} cannot change password {(cannotChange ? "on" : "off")} by {admin.SamAccountName}");
        if (NextPermissionsOutcome is { } forced)
        {
            NextPermissionsOutcome = null;
            return Task.FromResult(forced);
        }

        if (Descriptors.ContainsKey(user))
        {
            return Task.FromResult(DaclWrite.Apply(
                user,
                () => Descriptors.GetValueOrDefault(user),
                descriptor => ChangePasswordRights.Change(descriptor, cannotChange, UserSid(user)) is { } updated ? DaclEdit.To(updated) : DaclEdit.Stop(AdminChangeOutcome.Unsupported),
                updated =>
                {
                    PermissionsWrites++;
                    Descriptors[user] = AfterPermissionsWrite is { } other ? other(updated) : updated;
                },
                AdminChangeOutcome.NotFound));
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

    /// <summary>Group SIDs in a user's token, beyond their own SID.</summary>
    public Dictionary<Guid, List<string>> TokenGroups { get; } = [];

    private List<byte[]>? UserSid(Guid user) =>
        _objects.FirstOrDefault(item => item.Id == user)?.Text("objectSid") is { } sid
            ? [SidBytes(sid), .. TokenGroups.GetValueOrDefault(user, []).Select(SidBytes)]
            : null;
}
