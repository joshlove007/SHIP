using System.DirectoryServices.Protocols;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Queries;

namespace Ship.Broker;

// Saved queries. Searches run as the signed-in admin (S4U), so Active Directory's own permissions decide what each admin
// finds. The filters come from Ship.Broker.Core (BuiltInQueries, CustomQueries), which builds and escapes them; this file
// only runs them. Bulk actions change objects through the console's own directory calls (moves through AdminMoves).
internal sealed partial class ActiveDirectory : IQueryDirectory
{
    public Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, QuerySearch search, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(admin, connection =>
            SearchEntries(connection, search.BaseDn ?? _baseDn.Value, search.LdapFilter, SearchScope.Subtree, [.. search.Attributes], search.MaxEntries)), cancellationToken);
}
