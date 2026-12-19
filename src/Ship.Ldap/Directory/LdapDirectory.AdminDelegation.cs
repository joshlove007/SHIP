using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminDelegation;

namespace Ship.Ldap.Directory;

// Reading and changing permissions runs as the admin through S4U, so Active Directory's own permissions decide. Direct LDAP
// can't act as the admin, and these build on the object pages that aren't offered here (see LdapDirectory.AdminObjects.cs),
// so the broker core refuses them before any of these is called.
internal sealed partial class LdapDirectory : IAdminDelegationDirectory
{
    public Task<byte[]?> ReadSecurityAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) => throw DelegationUnavailable();

    public Task<AdminChangeOutcome> WriteDaclAsync(DirectoryAccount admin, Guid target, SecurityDescriptorData expected, byte[] descriptor, CancellationToken cancellationToken) =>
        throw DelegationUnavailable();

    public Task<AccessNames> ReadAccessNamesAsync(DirectoryAccount admin, CancellationToken cancellationToken) => throw DelegationUnavailable();

    public Task<IReadOnlyList<string>?> ReadTokenGroupsAsync(DirectoryAccount admin, Guid principal, CancellationToken cancellationToken) => throw DelegationUnavailable();

    private static NotSupportedException DelegationUnavailable() =>
        new("Permissions and delegation need the broker; direct LDAP mode can't act as the admin.");
}
