using System.DirectoryServices.Protocols;
using System.Globalization;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;

namespace Ship.Broker;

// "User cannot change password" on a user's Account tab: deny entries for the Change Password right in the account's
// permissions, read and written as the signed-in admin (S4U), so it needs their permission to read and change the account's
// permissions. Only the DACL is read and written (SecurityDescriptorFlagControl), and which entries change is decided by
// ChangePasswordRights in Ship.Broker.Core.
internal sealed partial class ActiveDirectory : IAdminAccountDirectory
{
    public Task<bool?> ReadCannotChangePasswordAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser<bool?>(admin, connection =>
        {
            try
            {
                return ReadDacl(connection, user) is { } descriptor ? ChangePasswordRights.IsDenied(descriptor) : null;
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
                return AsUser(admin, connection =>
                {
                    if (ReadDacl(connection, user) is not { } descriptor)
                    {
                        return AdminChangeOutcome.NotFound;
                    }

                    byte[]? updated;
                    try
                    {
                        updated = ChangePasswordRights.Change(descriptor, cannotChange);
                    }
                    catch (Exception ex) when (ex is FormatException or InvalidOperationException)
                    {
                        LogPermissionsChangeFailed(_logger, admin.SamAccountName, user, "permissions SHIP can't read", ex.Message);
                        return AdminChangeOutcome.Failed;
                    }

                    if (updated is null)
                    {
                        LogPermissionsChangeFailed(_logger, admin.SamAccountName, user, "not changed",
                            "a deny entry SHIP doesn't remove (inherited, or for more rights than changing the password) would stay");
                        return AdminChangeOutcome.Unsupported;
                    }

                    var request = new ModifyRequest(GuidDn(user), DirectoryAttributeOperation.Replace, "nTSecurityDescriptor", updated);
                    request.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
                    connection.SendRequest(request);
                    return AdminChangeOutcome.Done;
                });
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

    [LoggerMessage(EventId = 7408, Level = LogLevel.Warning, Message = "Changing \"User cannot change password\" in the permissions of user {User} failed for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogPermissionsChangeFailed(ILogger logger, string admin, Guid user, string result, string reason);
}
