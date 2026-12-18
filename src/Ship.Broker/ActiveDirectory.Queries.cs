using System.DirectoryServices.Protocols;
using System.Globalization;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Queries;

namespace Ship.Broker;

// Saved queries and bulk actions. Searches and moves run as the signed-in admin (S4U), so Active Directory's own
// permissions decide what each admin finds and may move. The filters come from Ship.Broker.Core (BuiltInQueries,
// CustomQueries), which builds and escapes them; this file only runs them.
internal sealed partial class ActiveDirectory : IQueryDirectory
{
    public Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, QuerySearch search, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(admin, connection =>
            SearchEntries(connection, _baseDn.Value, search.LdapFilter, SearchScope.Subtree, [.. search.Attributes], search.MaxEntries)), cancellationToken);

    public Task<AdminChangeOutcome> BulkMoveAsync(DirectoryAccount admin, Guid target, string relativeName, string newParent, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            try
            {
                return AsUser(admin, connection =>
                {
                    connection.SendRequest(new ModifyDNRequest(GuidDn(target), newParent, relativeName) { DeleteOldRdn = true });
                    return AdminChangeOutcome.Done;
                });
            }
            catch (DirectoryOperationException ex)
            {
                var code = ex.Response?.ResultCode;
                LogAdminObjectChangeFailed(_logger, admin.SamAccountName, "its location (move)", target, code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
                return code switch
                {
                    ResultCode.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                    ResultCode.NoSuchObject => AdminChangeOutcome.NotFound,
                    // Something with the same name is already in the destination.
                    ResultCode.EntryAlreadyExists => AdminChangeOutcome.Conflict,
                    ResultCode.UnwillingToPerform or ResultCode.ConstraintViolation or ResultCode.NamingViolation or ResultCode.ObjectClassViolation
                        or ResultCode.NotAllowedOnNonLeaf or ResultCode.AffectsMultipleDsas => AdminChangeOutcome.ValueRejected,
                    _ => AdminChangeOutcome.Failed,
                };
            }
            catch (LdapException ex)
            {
                LogAdminObjectChangeFailed(_logger, admin.SamAccountName, "its location (move)", target, ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
                return AdminChangeOutcome.Failed;
            }
        }, cancellationToken);
}
