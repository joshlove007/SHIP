using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;

namespace Ship.Ldap.Directory;

// Creating objects runs as the admin through S4U, so Active Directory's own permissions decide where each admin may create
// what. Direct LDAP can't act as the admin (the service account would decide instead), so it isn't offered in this mode.
internal sealed partial class LdapDirectory : IAdminCreateDirectory
{
    bool IAdminCreateDirectory.IsAvailable => false;

    public Task<IReadOnlyList<string>> UpnSuffixesAsync(CancellationToken cancellationToken) => throw CreateUnavailable();

    public Task<IReadOnlyList<AdminEntry>> FindAsync(DirectoryAccount admin, AdminLookup lookup, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken) =>
        throw CreateUnavailable();

    public Task<IReadOnlySet<AdminNameField>> FindNameClashesAsync(AdminNameQuery query, CancellationToken cancellationToken) => throw CreateUnavailable();

    public Task<AdminAddResult> AddAsync(DirectoryAccount admin, AdminNewEntry entry, CancellationToken cancellationToken) => throw CreateUnavailable();

    public Task<AdminChangeOutcome> SetPasswordAsync(DirectoryAccount admin, Guid target, string password, CancellationToken cancellationToken) => throw CreateUnavailable();

    public Task<AdminChangeOutcome> FinishUserAsync(DirectoryAccount admin, Guid target, int currentFlags, int newFlags, bool mustChangePassword, CancellationToken cancellationToken) =>
        throw CreateUnavailable();

    public Task<AdminChangeOutcome> ProtectFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) => throw CreateUnavailable();

    public Task<AdminChangeOutcome> DenyChildDeletionAsync(DirectoryAccount admin, Guid parent, CancellationToken cancellationToken) => throw CreateUnavailable();

    public Task<AdminChangeOutcome> DeleteAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) => throw CreateUnavailable();

    private static NotSupportedException CreateUnavailable() =>
        new("Creating objects needs the broker; direct LDAP mode can't act as the admin.");
}
