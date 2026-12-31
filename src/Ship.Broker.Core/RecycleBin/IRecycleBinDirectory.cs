using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.RecycleBin;

/// <summary>
/// The directory side of the AD Recycle Bin. Everything runs as the admin (S4U), so Active Directory's own permissions decide
/// who may list Deleted Objects and restore (reanimate) what's in it; nothing here runs with the broker's rights. It only moves
/// raw entries: what's read, what it means and what may be restored where is decided in the core.
/// </summary>
public interface IRecycleBinDirectory
{
    /// <summary>
    /// Whether the Recycle Bin optional feature is on (msDS-EnabledFeature on CN=Partitions, or the feature's
    /// msDS-EnabledFeatureBL), the lifetimes on CN=Directory Service and the forest root's DN, read as the admin.
    /// </summary>
    Task<RecycleBinState> ReadStateAsync(DirectoryAccount admin, CancellationToken cancellationToken);

    /// <summary>
    /// Up to <paramref name="maxEntries"/> entries directly in the domain's Deleted Objects container matching
    /// <paramref name="ldapFilter"/> (built by the core), deleted and recycled ones alike (the Show Deleted and Show Recycled
    /// controls), with DN values in extended form, newest deletions first where the directory can sort them. Null when the
    /// admin can't list the container.
    /// </summary>
    Task<AdminEntryPage?> SearchDeletedAsync(DirectoryAccount admin, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken);

    /// <summary>One object by objectGUID, deleted, recycled or not, with DN values in extended form; null when it doesn't exist or the admin can't see it.</summary>
    Task<AdminEntry?> ReadDeletedAsync(DirectoryAccount admin, Guid id, IReadOnlyList<string> attributes, CancellationToken cancellationToken);

    /// <summary>
    /// The groups a deleted object was directly in (DN values in extended form), which AD puts back when it's restored: its
    /// own memberOf and the groups whose member values name it, both read with the Show Deactivated Link control. Null when
    /// that can't be read in full.
    /// </summary>
    Task<IReadOnlyList<string>?> ReadDeletedMemberOfAsync(DirectoryAccount admin, Guid id, string deletedDistinguishedName, CancellationToken cancellationToken);

    /// <summary>
    /// Restores a deleted object as the admin: one modify, with the Show Deleted control, that removes isDeleted and sets its
    /// distinguishedName to <paramref name="newDistinguishedName"/> (an RDN the core escaped, under a container it read as the
    /// admin or has just restored).
    /// </summary>
    Task<AdminChangeOutcome> RestoreAsync(DirectoryAccount admin, Guid id, string newDistinguishedName, CancellationToken cancellationToken);
}

/// <summary>What the forest says about the Recycle Bin.</summary>
/// <param name="Enabled">Whether the feature is on; null when it couldn't be read.</param>
/// <param name="DeletedObjectLifetime">msDS-deletedObjectLifetime in days, when set.</param>
/// <param name="TombstoneLifetime">tombstoneLifetime in days, when set.</param>
/// <param name="LifetimesRead">Whether CN=Directory Service could be read (so a missing lifetime means the default).</param>
/// <param name="ForestRootDn">The forest root domain's DN (rootDomainNamingContext), when read.</param>
public sealed record RecycleBinState(bool? Enabled, long? DeletedObjectLifetime, long? TombstoneLifetime, bool LifetimesRead, string? ForestRootDn);
