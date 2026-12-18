using System.DirectoryServices.Protocols;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Entra;

namespace Ship.Broker;

// Sign in with Microsoft Entra ID. The token is checked in Ship.Broker.Core; all that's needed here is finding the account it
// names. Lookups run as the broker, like the lookups for password sign-in. Group membership comes from the admin console's
// IsMemberOfGroupAsync (ActiveDirectory.Admin.cs), which serves both interfaces.
internal sealed partial class ActiveDirectory : IEntraDirectory
{
    public Task<DirectoryAccount?> FindByUserPrincipalNameAsync(string userPrincipalName, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            // Only userPrincipalName: a token's name must never match someone else's sAMAccountName.
            var filter = $"(&(objectCategory=person)(objectClass=user)(userPrincipalName={LdapFilter.Escape(userPrincipalName)}))";
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(_baseDn.Value, filter, SearchScope.Subtree, AccountAttributes));
            return response.Entries.Count == 1 ? ToAccount(response.Entries[0]) : null;
        }), cancellationToken);
}