using Ship.Broker.Core;
using Ship.Broker.Core.Admin;

namespace Ship.Ldap.Directory;

// Groups, computers, OUs, the domain tree, the attribute editor and the Account and Organization tabs of a user's page read
// and write as the admin through S4U, so Active Directory's own permissions decide what each admin sees and changes. Direct
// LDAP has no way to act as the admin: the service account would decide instead, for any attribute of any object. So none
// of it is offered in this mode.
internal sealed partial class LdapDirectory : IAdminObjectDirectory, IAdminAccountDirectory
{
    bool IAdminObjectDirectory.IsAvailable => false;

    /// <summary>
    /// For "must change at next sign-in" on a reset: OpenLDAP has no "cannot change password" permission (ppolicy decides),
    /// so users may change theirs. Active Directory keeps it in the account's permissions, which direct LDAP can't read as
    /// the admin, so it's unknown, and SHIP won't require a change it can't tell is possible.
    /// </summary>
    public Task<bool?> ReadCannotChangePasswordAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) =>
        Task.FromResult<bool?>(_ad ? null : false);

    public Task<AdminChangeOutcome> SetCannotChangePasswordAsync(DirectoryAccount admin, Guid user, bool cannotChange, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();

    public Task<AdminEntry?> ReadAsync(DirectoryAccount admin, AdminTarget? target, IReadOnlyCollection<string> attributes, int maxValues, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();

    public Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, AdminEntrySearch search, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();

    public Task<DirectorySchema> ReadSchemaAsync(DirectoryAccount admin, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();

    public Task<bool?> IsProtectedFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();

    public Task<AdminChangeOutcome> ModifyAsync(
        DirectoryAccount admin, Guid target, IReadOnlyList<AdminModification> modifications, bool permissive, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();

    private static NotSupportedException ObjectsUnavailable() =>
        new("Groups, computers, OUs and the attribute editor need the broker; direct LDAP mode can't act as the admin.");
}
