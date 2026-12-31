using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.RecycleBin;

namespace Ship.Ldap.Directory;

// The AD Recycle Bin runs as the admin through S4U, so Active Directory's own permissions decide who may list and restore
// deleted objects. Direct LDAP can't act as the admin, so the broker core refuses these (event 7104) before any is called.
internal sealed partial class LdapDirectory : IRecycleBinDirectory
{
    public Task<RecycleBinState> ReadStateAsync(DirectoryAccount admin, CancellationToken cancellationToken) => throw RecycleBinUnavailable();

    public Task<AdminEntryPage?> SearchDeletedAsync(DirectoryAccount admin, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken) =>
        throw RecycleBinUnavailable();

    public Task<AdminEntry?> ReadDeletedAsync(DirectoryAccount admin, Guid id, IReadOnlyList<string> attributes, CancellationToken cancellationToken) =>
        throw RecycleBinUnavailable();

    public Task<IReadOnlyList<string>?> ReadDeletedMemberOfAsync(DirectoryAccount admin, Guid id, string deletedDistinguishedName, CancellationToken cancellationToken) =>
        throw RecycleBinUnavailable();

    public Task<AdminChangeOutcome> RestoreAsync(DirectoryAccount admin, Guid id, string newDistinguishedName, CancellationToken cancellationToken) =>
        throw RecycleBinUnavailable();

    private static NotSupportedException RecycleBinUnavailable() =>
        new("The AD Recycle Bin needs the broker; direct LDAP mode can't act as the admin.");
}