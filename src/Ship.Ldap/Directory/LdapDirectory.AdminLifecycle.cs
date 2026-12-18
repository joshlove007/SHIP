using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;

namespace Ship.Ldap.Directory;

// Copying users and renaming, moving and deleting objects run as the admin through S4U, so Active Directory's own permissions
// decide. Direct LDAP can't act as the admin, and these build on the object pages that aren't offered here (see
// LdapDirectory.AdminObjects.cs), so the broker core refuses them before any of these is called.
internal sealed partial class LdapDirectory : IAdminLifecycleDirectory
{
    public Task<IReadOnlyList<string>> UpnSuffixesAsync(CancellationToken cancellationToken) => throw LifecycleUnavailable();

    public Task<bool> IsNameTakenAsync(AdminNameCheck check, CancellationToken cancellationToken) => throw LifecycleUnavailable();

    public Task<AdminCreateResult> CreateUserAsync(
        DirectoryAccount admin, string containerDn, string rdn, IReadOnlyList<AdminModification> attributes, CancellationToken cancellationToken) =>
        throw LifecycleUnavailable();

    public Task<AdminChangeOutcome> SetInitialPasswordAsync(DirectoryAccount admin, Guid user, string password, bool mustChange, CancellationToken cancellationToken) =>
        throw LifecycleUnavailable();

    public Task<AdminChangeOutcome> EnableAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) => throw LifecycleUnavailable();

    public Task<AdminChangeOutcome> MoveAsync(DirectoryAccount admin, Guid target, string newRdn, string? newParentDn, CancellationToken cancellationToken) =>
        throw LifecycleUnavailable();

    public Task<AdminChangeOutcome> DeleteAsync(DirectoryAccount admin, Guid target, bool subtree, CancellationToken cancellationToken) => throw LifecycleUnavailable();

    public Task<AdminSubtree> ReadSubtreeAsync(DirectoryAccount admin, Guid root, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken) =>
        throw LifecycleUnavailable();

    public Task<AdminChangeOutcome> ClearDeletionProtectionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) => throw LifecycleUnavailable();

    public Task<bool?> IsRecycleBinEnabledAsync(DirectoryAccount admin, CancellationToken cancellationToken) => throw LifecycleUnavailable();

    private static NotSupportedException LifecycleUnavailable() =>
        new("Copying, renaming, moving and deleting objects need the broker; direct LDAP mode can't act as the admin.");
}
