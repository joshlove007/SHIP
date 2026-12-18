using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Queries;

namespace Ship.Ldap.Directory;

// Queries and bulk actions read and change objects as the admin, like groups, computers and the attribute editor, which
// direct LDAP can't do (see LdapDirectory.AdminObjects). They're refused before the directory is asked, since
// IAdminObjectDirectory.IsAvailable is false here.
internal sealed partial class LdapDirectory : IQueryDirectory
{
    public Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, QuerySearch search, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();

    public Task<AdminChangeOutcome> BulkMoveAsync(DirectoryAccount admin, Guid target, string relativeName, string newParent, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();
}
