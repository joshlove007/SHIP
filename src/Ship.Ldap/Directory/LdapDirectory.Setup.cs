using Ship.Broker.Core;
using Ship.Broker.Core.Setup;

namespace Ship.Ldap.Directory;

// Finishing setup: there's no token to read over LDAP, so this mode can't tell a domain administrator from anyone else and
// the setup wizard's admin group step refuses. The admin group comes from the setup page's direct LDAP form or policy.json.
internal sealed partial class LdapDirectory : ISetupDirectory
{
    public Task<SetupCallerCheck> CheckCallerAsync(DirectoryAccount account, string? group, CancellationToken cancellationToken) =>
        Task.FromResult(new SetupCallerCheck(SetupAdministrator.NotSupported, group is null ? SetupGroupMembership.NotAsked : SetupGroupMembership.No));

    public Task<string?> DomainAdminsGroupAsync(DirectoryAccount account, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
}
