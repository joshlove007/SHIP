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
        Task.Run(() =>
        {
            // The user's token (their SID and groups) is read with the broker's own rights, before impersonating the admin;
            // without it a deny for one of their groups can't be seen, so the answer is unknown.
            if (Token(user) is not { } token)
            {
                return null;
            }

            return AsUser<bool?>(admin, connection =>
            {
                try
                {
                    return ReadDacl(connection, user) is { } descriptor ? ChangePasswordRights.IsDenied(descriptor, token) : null;
                }
                catch (Exception ex) when (ex is DirectoryOperationException or FormatException)
                {
                    return null;
                }
            });
        }, cancellationToken);

    public Task<AdminChangeOutcome> SetCannotChangePasswordAsync(DirectoryAccount admin, Guid user, bool cannotChange, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            try
            {
                if (Token(user) is not { } token)
                {
                    LogPermissionsChangeFailed(_logger, admin.SamAccountName, user, "not changed", "the user's SID and groups couldn't be read");
                    return AdminChangeOutcome.Failed;
                }

                return AsUser(admin, connection => DaclWrite.Apply(
                    user,
                    () => ReadDacl(connection, user),
                    descriptor =>
                    {
                        byte[]? updated;
                        try
                        {
                            updated = ChangePasswordRights.Change(descriptor, cannotChange, token);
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

    /// <summary>The user's DACL (and nothing else of its security descriptor), or null when it isn't a user the admin can see.</summary>
    private static byte[]? ReadDacl(LdapConnection connection, Guid user)
    {
        var request = new SearchRequest(GuidDn(user), AdminDirectoryText.AllUsersFilter, SearchScope.Base, "nTSecurityDescriptor");
        request.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
        var response = (SearchResponse)connection.SendRequest(request);
        return response.Entries.Count == 1 ? Bytes(response.Entries[0], "nTSecurityDescriptor") : null;
    }

    /// <summary>
    /// The SIDs in the user's token: their own and every group they're in (tokenGroups: nested groups and the primary group
    /// included), read with the broker's own rights; null when they can't be read.
    /// </summary>
    private static List<byte[]>? Token(Guid user)
    {
        try
        {
            return AsBroker(connection =>
            {
                // tokenGroups is computed by the DC and can only be read with a base search on the user.
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(GuidDn(user), AdminDirectoryText.AllUsersFilter, SearchScope.Base, "objectSid", "tokenGroups"));
                if (response.Entries.Count != 1 || Bytes(response.Entries[0], "objectSid") is not { } sid || !response.Entries[0].Attributes.Contains("tokenGroups"))
                {
                    return null;
                }

                return (List<byte[]>?)[sid, .. response.Entries[0].Attributes["tokenGroups"].GetValues(typeof(byte[])).Cast<byte[]>()];
            });
        }
        catch (Exception ex) when (ex is DirectoryOperationException or LdapException)
        {
            return null;
        }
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
