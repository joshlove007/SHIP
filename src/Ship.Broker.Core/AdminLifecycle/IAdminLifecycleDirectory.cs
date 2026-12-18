using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// The directory side of copying users and renaming, moving and deleting objects. Changes run as the admin (S4U), so Active
/// Directory's own permissions decide; the name checks, the list of UPN suffixes and what's inside an object are read with
/// the broker's rights, so a name in use, or an object inside an OU, that the admin can't see still counts. What may be done,
/// to what, is decided in the core.
/// </summary>
public interface IAdminLifecycleDirectory
{
    /// <summary>The suffixes a sign-in name can end with: the AD DNS domain and the forest's alternate UPN suffixes.</summary>
    Task<IReadOnlyList<string>> UpnSuffixesAsync(CancellationToken cancellationToken);

    /// <summary>
    /// True when any object other than <see cref="AdminNameCheck.Except"/> uses the sAMAccountName or UPN, or answers to
    /// them at sign-in (sam@suffix for every known suffix, and the name before a known suffix as a sAMAccountName).
    /// </summary>
    Task<bool> IsNameTakenAsync(AdminNameCheck check, CancellationToken cancellationToken);

    /// <summary>
    /// Adds a user, as the admin, at <paramref name="rdn"/> under <paramref name="containerDn"/> (a DN the broker read as
    /// the admin), with every attribute in one LDAP add. Returns its objectGUID, or why it wasn't created.
    /// </summary>
    Task<AdminCreateResult> CreateUserAsync(
        DirectoryAccount admin, string containerDn, string rdn, IReadOnlyList<AdminModification> attributes, CancellationToken cancellationToken);

    /// <summary>Sets a new user's first password as the admin, and optionally makes them change it at next sign-in.</summary>
    Task<AdminChangeOutcome> SetInitialPasswordAsync(DirectoryAccount admin, Guid user, string password, bool mustChange, CancellationToken cancellationToken);

    /// <summary>Turns a new user's account on, as the admin, without undoing a change made meanwhile.</summary>
    Task<AdminChangeOutcome> EnableAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken);

    /// <summary>
    /// Renames and/or moves an object with one LDAP modify DN, as the admin. <paramref name="newRdn"/> is the escaped RDN
    /// (<c>CN=New name</c>); <paramref name="newParentDn"/> is a container the broker read as the admin, or null to stay.
    /// </summary>
    Task<AdminChangeOutcome> MoveAsync(DirectoryAccount admin, Guid target, string newRdn, string? newParentDn, CancellationToken cancellationToken);

    /// <summary>Deletes an object as the admin; with <paramref name="subtree"/>, everything inside it too (tree delete).</summary>
    Task<AdminChangeOutcome> DeleteAsync(DirectoryAccount admin, Guid target, bool subtree, CancellationToken cancellationToken);

    /// <summary>
    /// What's inside <paramref name="root"/> (every level, not the root itself) matching <paramref name="ldapFilter"/> (built
    /// by the core), read as the broker: Active Directory moves and tree-deletes everything inside an object, whatever the
    /// admin can see. With <paramref name="attributes"/> and whether each object is protected from accidental deletion (null
    /// when that can't be read), up to <paramref name="maxEntries"/>; <see cref="AdminSubtree.More"/> when there were more.
    /// </summary>
    Task<AdminSubtree> ReadSubtreeAsync(Guid root, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken);

    /// <summary>Removes the "Deny Everyone delete" entries ADUC's "Protect object from accidental deletion" puts on the object, as the admin.</summary>
    Task<AdminChangeOutcome> ClearDeletionProtectionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken);

    /// <summary>Whether the AD Recycle Bin is on in this forest; null when the admin can't read it.</summary>
    Task<bool?> IsRecycleBinEnabledAsync(DirectoryAccount admin, CancellationToken cancellationToken);
}

/// <param name="Except">The object being renamed, whose own names don't count.</param>
public sealed record AdminNameCheck(string? SamAccountName, string? UserPrincipalName, Guid? Except = null);

/// <summary>The new object's objectGUID when <see cref="Outcome"/> is <see cref="AdminChangeOutcome.Done"/>.</summary>
public sealed record AdminCreateResult(AdminChangeOutcome Outcome, Guid? Id);

public sealed record AdminSubtreeEntry(AdminEntry Entry, bool? ProtectedFromDeletion);

public sealed record AdminSubtree(IReadOnlyList<AdminSubtreeEntry> Entries, bool More);
