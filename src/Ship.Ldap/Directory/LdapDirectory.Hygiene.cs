using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Hygiene;

namespace Ship.Ldap.Directory;

// Scheduled stale account cleanup needs the broker on a DC, like the console's other object pages (see
// LdapDirectory.AdminObjects): the broker core refuses scheduled runs here, and the Stale accounts page, before any of these
// is called.
internal sealed partial class LdapDirectory : ICleanupDirectory
{
    public Task<AdminEntryPage> SearchAsync(IReadOnlyList<string> baseDns, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken) =>
        throw CleanupUnavailable();

    public Task<AdminEntry?> ReadAsync(Guid id, IReadOnlyList<string> attributes, CancellationToken cancellationToken) => throw CleanupUnavailable();

    public Task<AdminChangeOutcome> DisableAsync(Guid id, long expectedUserAccountControl, CancellationToken cancellationToken) => throw CleanupUnavailable();

    public Task<AdminChangeOutcome> MoveAsync(Guid id, string newRdn, string newParentDn, CancellationToken cancellationToken) => throw CleanupUnavailable();

    private static NotSupportedException CleanupUnavailable() =>
        new("Stale account cleanup needs the broker; direct LDAP mode doesn't offer it.");
}
