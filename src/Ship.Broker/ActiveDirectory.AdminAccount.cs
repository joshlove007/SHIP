using System.DirectoryServices.Protocols;
using System.Globalization;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;

namespace Ship.Broker;

// "User cannot change password" on a user's Account tab: deny entries for the Change Password right in the account's
// permissions, read and written as the signed-in admin (S4U), so it needs their permission to read and change the account's
// permissions. Only the DACL is read and written (SecurityDescriptorFlagControl), which entries change is decided by
// ChangePasswordRights in Ship.Broker.Core, and DaclWrite makes the change on a fresh read and checks it afterwards.
internal sealed partial class ActiveDirectory : IAdminAccountDirectory
{
    public Task<bool?> ReadCannotChangePasswordAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser<bool?>(admin, connection =>
        {
            try
            {
                return ReadDacl(connection, user, out var sid) is { } descriptor ? ChangePasswordRights.IsDenied(descriptor, sid) : null;
            }
            catch (Exception ex) when (ex is DirectoryOperationException or FormatException)
            {
                return null;
            }
        }), cancellationToken);

    public Task<AdminChangeOutcome> SetCannotChangePasswordAsync(DirectoryAccount admin, Guid user, bool cannotChange, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            try
            {
                byte[]? sid = null;
                return AsUser(admin, connection => DaclWrite.Apply(
                    () => ReadDacl(connection, user, out sid),
                    descriptor =>
                    {
                        byte[]? updated;
                        try
                        {
                            updated = ChangePasswordRights.Change(descriptor, cannotChange, sid);
                        }
                        catch (Exception ex) when (ex is FormatException or InvalidOperationException)
                        {
                            LogPermissionsChangeFailed(_logger, admin.SamAccountName, user, "permissions SHIP can't read", ex.Message);
                            return DaclEdit.Stop(AdminChangeOutcome.Failed);
                        }

                        if (updated is null)
                        {
                            LogPermissionsChangeFailed(_logger, admin.SamAccountName, user, "not changed",
                                "a deny entry SHIP doesn't remove (inherited, for more rights than changing the password, or for another group) would stay");
                            return DaclEdit.Stop(AdminChangeOutcome.Unsupported);
                        }

                        return DaclEdit.To(updated);
                    },
                    updated => WriteDacl(connection, user, updated),
                    AdminChangeOutcome.NotFound));
            }
            catch (FormatException ex)
            {
                // The copy read back after writing couldn't be read.
                LogPermissionsChangeFailed(_logger, admin.SamAccountName, user, "permissions SHIP can't read", ex.Message);
                return AdminChangeOutcome.Failed;
            }
            catch (DirectoryOperationException ex)
            {
                var code = ex.Response?.ResultCode;
                LogPermissionsChangeFailed(_logger, admin.SamAccountName, user, code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
                return code switch
                {
                    ResultCode.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                    ResultCode.NoSuchObject => AdminChangeOutcome.NotFound,
                    _ => AdminChangeOutcome.Failed,
                };
            }
            catch (LdapException ex)
            {
                LogPermissionsChangeFailed(_logger, admin.SamAccountName, user, ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
                return AdminChangeOutcome.Failed;
            }
        }, cancellationToken);

    /// <summary>
    /// The user's DACL (and nothing else of its security descriptor) and SID, or null when it isn't a user the admin can see.
    /// </summary>
    private static byte[]? ReadDacl(LdapConnection connection, Guid user, out byte[]? sid)
    {
        var request = new SearchRequest(GuidDn(user), AdminDirectoryText.AllUsersFilter, SearchScope.Base, "nTSecurityDescriptor", "objectSid");
        request.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
        var response = (SearchResponse)connection.SendRequest(request);
        sid = response.Entries.Count == 1 ? Bytes(response.Entries[0], "objectSid") : null;
        return response.Entries.Count == 1 ? Bytes(response.Entries[0], "nTSecurityDescriptor") : null;
    }

    /// <summary>Writes a whole DACL (and nothing else of the security descriptor) as made by <see cref="DaclWrite"/>.</summary>
    private static void WriteDacl(LdapConnection connection, Guid target, byte[] descriptor)
    {
        var write = new ModifyRequest(GuidDn(target), DirectoryAttributeOperation.Replace, "nTSecurityDescriptor", descriptor);
        write.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
        connection.SendRequest(write);
    }

    /// <summary>Any object's security descriptor with only its DACL, or null when the admin can't read it.</summary>
    private static byte[]? ReadAnyDacl(LdapConnection connection, Guid target)
    {
        var read = new SearchRequest(GuidDn(target), "(objectClass=*)", SearchScope.Base, "nTSecurityDescriptor");
        read.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
        var response = (SearchResponse)connection.SendRequest(read);
        return response.Entries.Count == 1 ? Bytes(response.Entries[0], "nTSecurityDescriptor") : null;
    }

    [LoggerMessage(EventId = 7408, Level = LogLevel.Warning, Message = "Changing \"User cannot change password\" in the permissions of user {User} failed for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogPermissionsChangeFailed(ILogger logger, string admin, Guid user, string result, string reason);
}
