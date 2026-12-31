namespace Ship.Channel;

/// <summary>
/// The AD Recycle Bin in the directory admin console: whether it's on, the deleted objects in the domain's Deleted Objects
/// container, and restoring them. Every call takes the admin's session and runs as the admin (S4U), so Active Directory's
/// own permissions decide (listing Deleted Objects and restoring need rights only Domain Admins have by default). Objects
/// are named by objectGUID only. None of them are offered in direct LDAP mode, and SHIP never turns the Recycle Bin on.
/// </summary>
public static class RecycleBinOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="AdminRecycleBinStatus"/>.</summary>
    public const string Status = "admin.recycleBin.status";

    /// <summary><see cref="AdminDeletedSearchRequest"/> → <see cref="AdminDeletedObjectList"/>.</summary>
    public const string Search = "admin.recycleBin.search";

    /// <summary><see cref="AdminObjectRequest"/> (a deleted object) → <see cref="AdminRestorePreview"/>: where it would go and what stops it.</summary>
    public const string RestorePreview = "admin.recycleBin.restorePreview";

    /// <summary><see cref="AdminRestoreRequest"/> → <see cref="AdminRestoreResult"/>.</summary>
    public const string Restore = "admin.recycleBin.restore";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to the Recycle Bin.</summary>
public static class RecycleBinErrorCodes
{
    /// <summary>The AD Recycle Bin isn't on in this forest, or SHIP can't tell whether it is.</summary>
    public const string RecycleBinOff = "admin_recycle_bin_off";

    /// <summary>Restoring deleted objects is turned off in the broker policy.</summary>
    public const string RestoreDisabled = "admin_restore_disabled";

    /// <summary>The admin can't list the Deleted Objects container (by default only Domain Admins can).</summary>
    public const string DeletedObjectsHidden = "admin_deleted_objects_hidden";

    /// <summary>It's been recycled (its deleted object lifetime is over), so it can't be restored.</summary>
    public const string Recycled = "admin_recycled";

    /// <summary>
    /// The OU it was in is deleted too. Restore that first (<see cref="AdminRestoreRequest.RestoreParents"/>) or choose another
    /// place. Also when the deleted OUs named there aren't the ones it was in now: check again.
    /// </summary>
    public const string ParentDeleted = "admin_restore_parent_deleted";

    /// <summary>The OU it was in doesn't exist anymore, or can't be used. Choose another place.</summary>
    public const string ParentUnavailable = "admin_restore_parent_unavailable";
}

/// <summary>Whether the AD Recycle Bin is on, and for how long deleted objects can be restored.</summary>
/// <param name="Enabled">Whether the Recycle Bin optional feature is on in this forest; null when SHIP can't tell.</param>
/// <param name="RestorableDays">
/// How many days after deletion an object can be restored (msDS-deletedObjectLifetime, or tombstoneLifetime when that isn't
/// set, or 60 days when neither is); null when the forest's settings can't be read.
/// </param>
/// <param name="Forest">The forest root domain's DNS name, for the command that turns the Recycle Bin on; null when unknown.</param>
/// <param name="RestoreAllowed">Whether the broker policy lets admins restore deleted objects.</param>
public sealed record AdminRecycleBinStatus(bool? Enabled, int? RestorableDays, string? Forest, bool RestoreAllowed);

/// <summary>Which deleted objects a search looks for.</summary>
public enum AdminDeletedFilter
{
    Any,
    User,
    Group,
    Computer,
    Contact,
    OrganizationalUnit,
}

/// <summary>Payload of <see cref="RecycleBinOperations.Search"/>. Pages are zero-based; newest deletions first.</summary>
/// <param name="Query">Only objects whose name, username or display name contains this text.</param>
public sealed record AdminDeletedSearchRequest(
    SessionRequest Session,
    string? Query,
    AdminDeletedFilter Filter = AdminDeletedFilter.Any,
    int Page = 0,
    int PageSize = AdminDeletedSearchRequest.DefaultPageSize)
{
    public const int DefaultPageSize = 25;
    public const int MaxPageSize = 50;
    public const int MaxQueryLength = 128;
}

/// <summary>Where a deleted object was when it was deleted.</summary>
/// <param name="Id">The objectGUID of that OU or container, when known.</param>
/// <param name="Name">Its name (without the mark Active Directory adds to deleted objects).</param>
/// <param name="Location">Where it is, like <c>example.test/Staff</c>; for a deleted one, where it was.</param>
/// <param name="Deleted">It's deleted too, so it has to be restored first.</param>
/// <param name="Exists">It still exists (deleted or not) and the admin can see it. False: it's gone, or hidden from the admin.</param>
public sealed record AdminDeletedParent(Guid? Id, AdminObjectKind Kind, string Name, string Location, bool Deleted, bool Exists);

/// <summary>One deleted object.</summary>
/// <param name="Id">Its objectGUID, which stays the same when it's restored.</param>
/// <param name="Name">The name it had (msDS-LastKnownRDN).</param>
/// <param name="DeletedAt">When it was deleted (whenChanged, as ADAC shows it).</param>
/// <param name="LastKnownParent">Where it was, when that's known.</param>
/// <param name="Restorable">Still restorable. False: it's been recycled, and only Active Directory's tombstone remains.</param>
/// <param name="IsProtected">adminCount=1 (a member, or former member, of a protected group such as Domain Admins).</param>
/// <param name="IsCritical">An object SHIP never restores (krbtgt, a domain controller, a critical system object).</param>
public sealed record AdminDeletedObject(
    Guid Id,
    AdminObjectKind Kind,
    string Name,
    string? SamAccountName,
    string? Detail,
    DateTimeOffset? DeletedAt,
    AdminDeletedParent? LastKnownParent,
    bool Restorable,
    bool IsProtected,
    bool IsCritical);

/// <summary>A page of deleted objects.</summary>
/// <param name="Truncated">More deleted objects match than the broker looks at, so some may be left out; narrow the search.</param>
/// <param name="Total">How many matched, when the broker counted them all.</param>
public sealed record AdminDeletedObjectList(
    IReadOnlyList<AdminDeletedObject> Items,
    int Page,
    int PageSize,
    bool HasMore,
    bool Truncated,
    int? Total);

/// <summary>What restoring a deleted object would do, and whether SHIP would do it.</summary>
/// <param name="Parent">Where it goes back to by default: the OU or container it was in, when that still exists and can hold it.</param>
/// <param name="DeletedParents">
/// The deleted OUs it was in, outermost first, that <see cref="AdminRestoreRequest.RestoreParents"/> names to restore them before it;
/// empty when it was in an OU that still exists.
/// </param>
/// <param name="ParentProblem">Why it can't go back where it was (so another place must be chosen), or null.</param>
/// <param name="NameTaken">Something in the default place already has its name, so it needs a new one there.</param>
/// <param name="Blocker">Why SHIP won't restore it at all, or null.</param>
/// <param name="ProtectedOrAdmin">It's protected, or restoring it may make a SHIP admin. Only changes what the dialog says.</param>
public sealed record AdminRestorePreview(
    AdminDeletedObject Target,
    AdminObjectSummary? Parent,
    IReadOnlyList<AdminDeletedObject> DeletedParents,
    string? ParentProblem,
    bool NameTaken,
    bool NeedsRecentSignIn,
    string? Blocker,
    bool ProtectedOrAdmin = false);

/// <summary>Payload of <see cref="RecycleBinOperations.Restore"/>.</summary>
/// <param name="Target">The deleted object (objectGUID).</param>
/// <param name="Destination">An OU or container to restore it into (objectGUID); null for where it was.</param>
/// <param name="NewName">A new name, when the old one is taken; null keeps the name it had.</param>
/// <param name="RestoreParents">
/// With no <paramref name="Destination"/>, when the OU it was in is deleted too: those OUs (objectGUIDs, outermost first,
/// as <see cref="AdminRestorePreview.DeletedParents"/> showed them), restored first. They must be exactly the ones the broker
/// finds now, so nothing the admin didn't see comes back.
/// </param>
public sealed record AdminRestoreRequest(
    SessionRequest Session, string Target, string? Destination = null, string? NewName = null, IReadOnlyList<string>? RestoreParents = null);

/// <summary>What was restored.</summary>
/// <param name="Objects">Each object restored or tried, parents first.</param>
/// <param name="Restored">The object as it is now, read again as the admin, when it was restored and can be read.</param>
public sealed record AdminRestoreResult(IReadOnlyList<AdminLifecycleOutcome> Objects, AdminObjectSummary? Restored);
