using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// The directory side of the Permissions tab and the Delegate control wizard. Everything runs as the signed-in admin (S4U),
/// so Active Directory's own permissions decide who may read and change an object's permissions. Objects are named by
/// objectGUID only; what's read and what's written is decided in the core.
/// </summary>
public interface IAdminDelegationDirectory
{
    /// <summary>
    /// The object's owner and DACL (only those parts, through the SD flags control) as a self-relative security descriptor,
    /// read as the admin; null when the admin can't read them (or the object is gone).
    /// </summary>
    Task<byte[]?> ReadSecurityAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken);

    /// <summary>
    /// Writes <paramref name="descriptor"/> (a DACL only) to the object as the admin, with the SD flags control set to the
    /// DACL so the owner, group and auditing stay as they are, through <see cref="DaclWrite"/> like every other permissions
    /// change: only if the object's DACL and DACL flags, read again on the same connection just before, are still
    /// <paramref name="expected"/>'s (otherwise <see cref="AdminChangeOutcome.Conflict"/>), and checked by reading it back.
    /// A write whose read-back is missing or differs is <see cref="AdminChangeOutcome.Unverified"/>: it was made, so the
    /// caller records it rather than retrying.
    /// </summary>
    Task<AdminChangeOutcome> WriteDaclAsync(DirectoryAccount admin, Guid target, SecurityDescriptorData expected, byte[] descriptor, CancellationToken cancellationToken);

    /// <summary>
    /// The schemaIDGUID of every class and attribute (with each attribute's attributeSecurityGUID) and the forest's extended
    /// rights (CN=Extended-Rights in the configuration partition), read as the admin. Everyone can read these.
    /// </summary>
    Task<AccessNames> ReadAccessNamesAsync(DirectoryAccount admin, CancellationToken cancellationToken);

    /// <summary>
    /// The SIDs of every security group <paramref name="principal"/> is in, nested and primary groups included (tokenGroups,
    /// read as the admin); null when they can't be read.
    /// </summary>
    Task<IReadOnlyList<string>?> ReadTokenGroupsAsync(DirectoryAccount admin, Guid principal, CancellationToken cancellationToken);
}
