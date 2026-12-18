namespace Ship.Channel;

/// <summary>
/// Object lifecycle in the directory admin console: copying a user, renaming, moving and deleting objects. Like
/// <see cref="AdminObjectOperations"/>, every call takes the admin's session, runs as the admin (S4U) and names objects
/// by objectGUID only. None of them are offered in direct LDAP mode.
/// </summary>
public static class AdminLifecycleOperations
{
    /// <summary><see cref="AdminObjectRequest"/> (a user) → <see cref="AdminUserCopyTemplate"/>: what a copy of the user would get.</summary>
    public const string CopyTemplate = "admin.users.copyTemplate";

    /// <summary><see cref="AdminUserCopyRequest"/> → <see cref="AdminUserCopyResult"/>: creates the new user as the admin.</summary>
    public const string CopyUser = "admin.users.copy";

    /// <summary><see cref="SessionRequest"/> → <see cref="AdminUpnSuffixes"/>: the suffixes a sign-in name can end with.</summary>
    public const string UpnSuffixes = "admin.directory.upnSuffixes";

    /// <summary><see cref="AdminRenameRequest"/> → <see cref="AdminObjectDetails"/>.</summary>
    public const string Rename = "admin.objects.rename";

    /// <summary><see cref="AdminMoveRequest"/> → <see cref="AdminLifecycleResult"/>: moves one or more objects into a container.</summary>
    public const string Move = "admin.objects.move";

    /// <summary><see cref="AdminObjectRequest"/> → <see cref="AdminDeletePreview"/>: what deleting the object would lose.</summary>
    public const string DeletePreview = "admin.objects.deletePreview";

    /// <summary><see cref="AdminDeleteRequest"/> → <see cref="AdminLifecycleResult"/>.</summary>
    public const string Delete = "admin.objects.delete";

    /// <summary>
    /// <see cref="AdminObjectRequest"/> → <see cref="AdminDeletePreview"/>: clears "Protect object from accidental deletion" so
    /// the object can be moved or deleted. A step of its own, audited on its own.
    /// </summary>
    public const string ClearDeletionProtection = "admin.objects.clearDeletionProtection";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to copying, renaming, moving and deleting.</summary>
public static class AdminLifecycleErrorCodes
{
    /// <summary>Another object already uses the name, username or sign-in name.</summary>
    public const string NameTaken = "admin_name_taken";

    /// <summary>The object is protected from accidental deletion, so it can't be moved or deleted until that's cleared.</summary>
    public const string ProtectedFromDeletion = "admin_protected_from_deletion";

    /// <summary>The OU or container isn't empty, and deleting what's inside wasn't asked for (or isn't allowed).</summary>
    public const string NotEmpty = "admin_not_empty";

    /// <summary>The typed name or the confirmed count doesn't match the object as it is now.</summary>
    public const string ConfirmationMismatch = "admin_confirmation_mismatch";

    /// <summary>Too many objects for one request (a bulk move, or what's inside an OU to delete).</summary>
    public const string TooMany = "admin_too_many";

    /// <summary>Deleting (or deleting what's inside an OU) is turned off in the broker policy.</summary>
    public const string DeleteDisabled = "admin_delete_disabled";

    /// <summary>The move includes the admin's own account; the admin has to confirm it first.</summary>
    public const string SelfMoveUnconfirmed = "admin_self_move_unconfirmed";

    /// <summary>The object was created or renamed, but a later step didn't apply. The message says which.</summary>
    public const string PartiallyApplied = "admin_lifecycle_partially_applied";
}

/// <summary>One attribute copied from the source user. Text values are as stored; link values (DN-valued attributes such as manager) show the object's name and carry its objectGUID.</summary>
/// <param name="Name">The attribute's lDAPDisplayName.</param>
/// <param name="Label">How the form labels it.</param>
public sealed record AdminCopyValue(string Name, string Label, IReadOnlyList<AdminAttributeValue> Values, bool IsLink = false);

/// <summary>What a copy of a user gets: the attributes and groups SHIP copies, and where the copy goes by default.</summary>
/// <param name="Container">The source's OU or container, where the copy goes unless the admin picks another; null when it can't be read.</param>
/// <param name="Attributes">The attributes the broker policy copies that the source has set. Profile paths show the source's username as %username%.</param>
/// <param name="Groups">The groups the source is a direct member of that the admin can see (the primary group isn't listed; new users start in Domain Users).</param>
/// <param name="GroupsTruncated">The source is in more groups than a copy takes.</param>
/// <param name="UpnSuffix">The suffix of the source's sign-in name.</param>
public sealed record AdminUserCopyTemplate(
    AdminObjectSummary Source,
    AdminObjectSummary? Container,
    IReadOnlyList<AdminCopyValue> Attributes,
    IReadOnlyList<AdminObjectSummary> Groups,
    bool GroupsTruncated,
    string? UpnSuffix,
    IReadOnlyList<string> UpnSuffixes);

/// <summary>An attribute to set on the copy. DN values are objectGUIDs; %username% in text becomes the new username.</summary>
public sealed record AdminCopyField(string Name, IReadOnlyList<string> Values);

/// <summary>Payload of <see cref="AdminLifecycleOperations.CopyUser"/>. Names are checked for uniqueness the way registration checks them.</summary>
/// <param name="Source">The user being copied (objectGUID).</param>
/// <param name="Container">Where the new user goes (objectGUID of an OU or container).</param>
/// <param name="Name">The full name, which becomes the CN.</param>
/// <param name="Groups">Groups to add the new user to (objectGUIDs).</param>
/// <param name="AcceptPasswordProblems">
/// After a <see cref="PasswordQualityErrorCodes.Warning"/>: the problem codes the admin was shown and chose to accept, as
/// for <see cref="AdminPasswordResetRequest.AcceptProblems"/>.
/// </param>
public sealed record AdminUserCopyRequest(
    SessionRequest Session,
    string Source,
    string Container,
    string Name,
    string? GivenName,
    string? Initials,
    string? Surname,
    string? DisplayName,
    string SamAccountName,
    string UserPrincipalName,
    string Password,
    bool MustChangePassword,
    bool PasswordNeverExpires,
    bool AccountDisabled,
    IReadOnlyList<AdminCopyField> Attributes,
    IReadOnlyList<string> Groups,
    IReadOnlyList<string>? AcceptPasswordProblems = null)
{
    public const int MaxAttributes = 50;
    public const int MaxValuesPerAttribute = 20;
    public const int MaxValueLength = 2048;
    public const int MaxGroups = 100;

    public override string ToString() =>
        $"{nameof(AdminUserCopyRequest)} {{ Source = {Source}, Container = {Container}, SamAccountName = {SamAccountName}, Attributes = {Attributes?.Count ?? 0}, Groups = {Groups?.Count ?? 0}, AcceptPasswordProblems = {string.Join(", ", AcceptPasswordProblems ?? [])} }}";
}

/// <summary>The new user, and what happened to each group it was added to.</summary>
/// <param name="Warning">Set when the user exists but something after creating it needs the admin's attention.</param>
public sealed record AdminUserCopyResult(Guid Id, string Name, string SamAccountName, bool Enabled, IReadOnlyList<AdminMembershipOutcome> Groups, string? Warning = null);

public sealed record AdminUpnSuffixes(IReadOnlyList<string> Suffixes);

/// <summary>
/// Payload of <see cref="AdminLifecycleOperations.Rename"/>. <see cref="Name"/> is the new name in the object's DN (CN or OU);
/// the other names are only for users (and the pre-Windows 2000 name for groups): null leaves one as it is, empty text clears
/// it (first name, last name and display name only). Computers keep their username and DNS name: rename the computer in
/// Windows instead.
/// </summary>
/// <param name="Seen">
/// The values the admin saw when they opened the dialog, by attribute ("name" for the name in the DN, then displayName,
/// givenName, sn, sAMAccountName, userPrincipalName; null for none): a name left as seen is kept as it is now, and one
/// changed since is refused rather than written over.
/// </param>
public sealed record AdminRenameRequest(
    SessionRequest Session,
    string Target,
    string Name,
    string? DisplayName = null,
    string? GivenName = null,
    string? Surname = null,
    string? SamAccountName = null,
    string? UserPrincipalName = null,
    IReadOnlyDictionary<string, string?>? Seen = null);

/// <summary>Payload of <see cref="AdminLifecycleOperations.Move"/>.</summary>
/// <param name="Targets">The objects to move (objectGUIDs).</param>
/// <param name="Destination">The OU or container to move them into (objectGUID).</param>
/// <param name="ConfirmSelf">The admin confirmed moving their own account.</param>
public sealed record AdminMoveRequest(SessionRequest Session, IReadOnlyList<string> Targets, string Destination, bool ConfirmSelf = false)
{
    public const int MaxTargets = 500;
}

/// <summary>What happened to one object of a move or delete.</summary>
public sealed record AdminLifecycleOutcome(Guid Id, string Name, bool Done, string? ErrorCode = null, string? ErrorMessage = null);

public sealed record AdminLifecycleResult(IReadOnlyList<AdminLifecycleOutcome> Objects);

/// <summary>What deleting an object would lose, and whether SHIP would do it.</summary>
/// <param name="ConfirmText">What the admin types to confirm: the object's name.</param>
/// <param name="ProtectedFromDeletion">"Protect object from accidental deletion" is set; null when the permissions can't be read.</param>
/// <param name="MemberOfCount">Direct group memberships it loses (users, groups, computers, contacts).</param>
/// <param name="MemberCount">For groups: direct members that lose the membership.</param>
/// <param name="ChildCount">For OUs and containers: objects inside (every level), up to the policy's limit.</param>
/// <param name="ChildCountTruncated">More objects are inside than SHIP counts; it won't delete it with them.</param>
/// <param name="ProtectedChildren">Objects inside that are protected from accidental deletion.</param>
/// <param name="RecycleBinEnabled">Whether the AD Recycle Bin is on, so a deleted object can be restored; null when unknown.</param>
/// <param name="Blocker">Why SHIP won't delete it at all, when that's the case.</param>
/// <param name="SubtreeAllowed">Whether the policy lets this console delete an OU together with what's inside.</param>
/// <param name="Blockers">Every reason SHIP won't delete it (<paramref name="Blocker"/> is the first).</param>
/// <param name="OnlyProtectionBlocks">Its own protection from accidental deletion is the only reason: clearing it would let it be deleted.</param>
/// <param name="MemberOfTruncated">It's in more groups than SHIP read (or its groups are hidden): <paramref name="MemberOfCount"/> is a lower bound.</param>
/// <param name="MemberCountTruncated">The group has more members than SHIP read (or they're hidden): <paramref name="MemberCount"/> is a lower bound.</param>
public sealed record AdminDeletePreview(
    AdminObjectSummary Target,
    string ConfirmText,
    bool? ProtectedFromDeletion,
    int MemberOfCount,
    int? MemberCount,
    int? ChildCount,
    bool ChildCountTruncated,
    int ProtectedChildren,
    bool? RecycleBinEnabled,
    bool NeedsRecentSignIn,
    string? Blocker,
    bool SubtreeAllowed,
    IReadOnlyList<string>? Blockers = null,
    bool OnlyProtectionBlocks = false,
    bool MemberOfTruncated = false,
    bool MemberCountTruncated = false);

/// <summary>Payload of <see cref="AdminLifecycleOperations.Delete"/>.</summary>
/// <param name="ConfirmText">The object's name, typed by the admin.</param>
/// <param name="Subtree">Delete what's inside an OU or container too.</param>
/// <param name="ConfirmChildCount">With <see cref="Subtree"/>: the number of objects inside the admin confirmed; it must match the count now.</param>
public sealed record AdminDeleteRequest(SessionRequest Session, string Target, string ConfirmText, bool Subtree = false, int? ConfirmChildCount = null);
