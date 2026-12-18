using System.DirectoryServices.Protocols;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Entra;

namespace Ship.Broker;

// Sign in with Microsoft Entra ID. The token is checked in Ship.Broker.Core; all that's needed here is finding the account it
// names and, for AllowedGroups, its group membership. Both run as the broker, like the lookups for password sign-in.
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

    // Like the admin console's check, but a missing group is reported as an EntraSignIn setting.
    Task<bool> IEntraDirectory.IsMemberOfGroupAsync(DirectoryAccount account, string group, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            if (FindGroupSid(group) is not { } groupSid)
            {
                LogEntraGroupMissing(_logger, group);
                return false;
            }

            using var identity = S4UIdentity(account);
            return identity.Groups?.Contains(groupSid) == true;
        }, cancellationToken);

    [LoggerMessage(EventId = 1106, Level = LogLevel.Warning, Message = "The group '{Group}' in EntraSignIn AllowedGroups wasn't found, so it lets nobody sign in.")]
    private static partial void LogEntraGroupMissing(ILogger logger, string group);
}