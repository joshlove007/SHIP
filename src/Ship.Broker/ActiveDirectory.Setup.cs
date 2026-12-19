using System.DirectoryServices.Protocols;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.Setup;

namespace Ship.Broker;

// Finishing setup: whether the person choosing the first admin group is a domain administrator, from their own S4U token
// as the DC computes it (nested groups included). WindowsIdentity.Groups lists enabled groups only, so a group held for deny
// only (a filtered token) never counts.
internal sealed partial class ActiveDirectory : ISetupDirectory
{
    private static readonly SecurityIdentifier BuiltinAdministrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    public Task<SetupCallerCheck> CheckCallerAsync(DirectoryAccount account, string? group, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            using var identity = S4UIdentity(account);
            var groups = identity.Groups;
            var administrator = groups?.Contains(BuiltinAdministrators) == true ? SetupAdministrator.Yes : SetupAdministrator.No;
            if (group is null)
            {
                return new SetupCallerCheck(administrator, SetupGroupMembership.NotAsked);
            }

            var membership = FindGroupSid(group) is not { } groupSid ? SetupGroupMembership.NotFound
                : groups?.Contains(groupSid) == true ? SetupGroupMembership.Yes
                : SetupGroupMembership.No;
            return new SetupCallerCheck(administrator, membership);
        }, cancellationToken);

    public Task<string?> DomainAdminsGroupAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            if (new SecurityIdentifier(account.Sid).AccountDomainSid is not { } domain)
            {
                return null;
            }

            var sid = new SecurityIdentifier(WellKnownSidType.AccountDomainAdminsSid, domain);
            return AsBroker(connection =>
            {
                try
                {
                    var response = (SearchResponse)connection.SendRequest(new SearchRequest($"<SID={sid.Value}>", "(objectCategory=group)", SearchScope.Base, "sAMAccountName"));
                    return response.Entries.Count == 1 ? Text(response.Entries[0], "sAMAccountName") : null;
                }
                catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject)
                {
                    return null;
                }
            });
        }, cancellationToken);
}
