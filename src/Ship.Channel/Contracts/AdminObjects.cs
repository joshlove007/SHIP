namespace Ship.Channel;

/// <summary>
/// The directory admin console beyond users: browsing the domain tree, groups and their members, computers, OUs, and the
/// "All attributes" view and editor for any object. Like <see cref="AdminOperations"/>, every call takes the admin's
/// session and runs as the admin (S4U), and objects are named by objectGUID only.
/// </summary>
public static class AdminObjectOperations
{
    /// <summary><see cref="AdminChildrenRequest"/> → <see cref="AdminObjectList"/>: one level of the tree, or an OU's contents.</summary>
    public const string Children = "admin.objects.children";

    /// <summary><see cref="AdminObjectSearchRequest"/> → <see cref="AdminObjectList"/>: groups, computers, containers, or anything that can be a member.</summary>
    public const string Search = "admin.objects.search";

    /// <summary><see cref="AdminObjectRequest"/> → <see cref="AdminObjectDetails"/>.</summary>
    public const string Get = "admin.objects.get";

    /// <summary><see cref="AdminMembersRequest"/> → <see cref="AdminObjectList"/>: a group's members, a page at a time.</summary>
    public const string Members = "admin.groups.members";

    /// <summary>
    /// <see cref="AdminMembershipChangeRequest"/> → <see cref="AdminMembershipChangeResult"/>: adds members to groups or removes
    /// them, from either side (a group's members, or the groups a user or computer is in).
    /// </summary>
    public const string ChangeMembership = "admin.groups.changeMembership";

    /// <summary>
    /// <see cref="AdminObjectRequest"/> → <see cref="AdminGroupRoute"/>: whether joining a group can make someone a SHIP admin,
    /// for pages that add people to a group without the admin picking it.
    /// </summary>
    public const string LeadsToAdmins = "admin.groups.leadsToAdmins";

    /// <summary><see cref="AdminSetEnabledRequest"/> (with a computer's objectGUID) → <see cref="AdminObjectDetails"/>.</summary>
    public const string SetComputerEnabled = "admin.computers.setEnabled";

    /// <summary><see cref="AdminObjectRequest"/> → <see cref="AdminAttributeSheet"/>: every attribute the object's classes allow.</summary>
    public const string Attributes = "admin.attributes.get";

    /// <summary><see cref="AdminAttributeChangeRequest"/> → <see cref="AdminAttributeSheet"/>, applied as the admin in one change.</summary>
    public const string ChangeAttributes = "admin.attributes.change";
}

/// <param name="LeadsToAdmins">It's SHIP's admin group or nested in it, or that can't be told.</param>
public sealed record AdminGroupRoute(bool LeadsToAdmins);

/// <summary>What kind of directory object something is, for icons and the pages that open it.</summary>
public enum AdminObjectKind
{
    Domain,
    OrganizationalUnit,
    Container,
    User,
    Group,
    Computer,
    Contact,
    ServiceAccount,
    Other,
}

/// <summary>Which objects a search looks for.</summary>
public enum AdminObjectFilter
{
    Any,

    /// <summary>OUs and containers.</summary>
    Container,
    User,
    Group,
    Computer,
    Contact,

    /// <summary>Anything that can be a group member: users, groups, computers, contacts and service accounts.</summary>
    Member,
}

/// <summary>One object in a list. <see cref="Id"/> (the objectGUID) is how the portal names it in later requests.</summary>
/// <param name="Location">The container as a readable path, like <c>example.test/Staff</c>.</param>
/// <param name="Detail">A second line for lists: the sign-in name of a user, the DNS name of a computer, a group's scope and type.</param>
/// <param name="Enabled">For users and computers; null for everything else.</param>
public sealed record AdminObjectSummary(
    Guid Id,
    AdminObjectKind Kind,
    string Name,
    string DistinguishedName,
    string Location,
    string? SamAccountName = null,
    string? Description = null,
    string? Detail = null,
    bool? Enabled = null,
    bool IsProtected = false);

/// <summary>A page of objects.</summary>
/// <param name="Parent">The container listed, for <see cref="AdminObjectOperations.Children"/> and <see cref="AdminObjectOperations.Members"/>.</param>
/// <param name="Truncated">More objects exist than the broker looks at; narrow the search.</param>
/// <param name="Total">How many matched, when the broker counted them all.</param>
public sealed record AdminObjectList(
    AdminObjectSummary? Parent,
    IReadOnlyList<AdminObjectSummary> Items,
    int Page,
    int PageSize,
    bool HasMore,
    bool Truncated = false,
    int? Total = null);

/// <summary>Payload of <see cref="AdminObjectOperations.Children"/>.</summary>
/// <param name="Parent">The container's objectGUID; null for the domain itself.</param>
/// <param name="ContainersOnly">Only OUs and containers, for the tree.</param>
/// <param name="Advanced">Also objects ADUC only shows with Advanced Features on (showInAdvancedViewOnly), such as System.</param>
/// <param name="Query">Only children whose name contains this text.</param>
public sealed record AdminChildrenRequest(
    SessionRequest Session,
    string? Parent,
    bool ContainersOnly,
    bool Advanced = false,
    string? Query = null,
    int Page = 0,
    int PageSize = AdminChildrenRequest.DefaultPageSize)
{
    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 200;
    public const int MaxQueryLength = 128;
}

/// <summary>Payload of <see cref="AdminObjectOperations.Search"/>. Pages are zero-based.</summary>
/// <param name="Advanced">Also find what ADUC only shows with Advanced Features (showInAdvancedViewOnly), as every search did before the tree's search followed its switch.</param>
public sealed record AdminObjectSearchRequest(
    SessionRequest Session,
    string? Query,
    AdminObjectFilter Filter,
    int Page = 0,
    int PageSize = AdminObjectSearchRequest.DefaultPageSize,
    bool Advanced = true)
{
    public const int DefaultPageSize = 25;
    public const int MaxPageSize = 50;
    public const int MaxQueryLength = 128;
}

/// <summary>Payload of <see cref="AdminObjectOperations.Get"/> and <see cref="AdminObjectOperations.Attributes"/>.</summary>
/// <param name="Target">The object's objectGUID, as returned in an earlier result.</param>
public sealed record AdminObjectRequest(SessionRequest Session, string Target);

/// <summary>A link to another object, from a DN-valued attribute. <see cref="Id"/> is null when the object can't be resolved.</summary>
public sealed record AdminObjectLink(Guid? Id, string Name, string DistinguishedName);

public enum AdminGroupScope
{
    DomainLocal,
    Global,
    Universal,

    /// <summary>A built-in local group such as Administrators (domain local, created by the system).</summary>
    Builtin,
    Unknown,
}

/// <param name="GroupType">The raw groupType, as stored (signed).</param>
/// <param name="MemberCount">Direct members listed in <c>member</c>; primary group members aren't in it.</param>
/// <param name="MembersLocked">The directory connection refuses changes to its members (the Linux broker's protected groups).</param>
public sealed record AdminGroupInfo(
    AdminGroupScope Scope,
    bool IsSecurity,
    long GroupType,
    string? Mail,
    string? Notes,
    int MemberCount,
    bool MemberCountTruncated,
    bool MembersLocked = false);

/// <param name="IsDomainController">SHIP never changes domain controller accounts.</param>
public sealed record AdminComputerInfo(
    string? DnsHostName,
    string? OperatingSystem,
    string? OperatingSystemVersion,
    DateTimeOffset? LastLogon,
    string? Location,
    DateTimeOffset? PasswordLastSet,
    bool IsDomainController);

/// <param name="ProtectedFromAccidentalDeletion">Null when the permissions couldn't be read.</param>
public sealed record AdminContainerInfo(bool? ProtectedFromAccidentalDeletion);

/// <summary>Any directory object's details, as the admin can read them.</summary>
/// <param name="IsCritical">An object SHIP never changes: krbtgt, domain controllers, the domain itself, AdminSDHolder and system containers.</param>
/// <param name="PrimaryGroup">For users and computers: the primary group, which isn't listed in <see cref="MemberOf"/>.</param>
public sealed record AdminObjectDetails(
    AdminObjectSummary Summary,
    string? Sid,
    IReadOnlyList<string> ObjectClasses,
    AdminObjectLink? ManagedBy,
    DateTimeOffset? Created,
    DateTimeOffset? Modified,
    bool IsCritical,
    IReadOnlyList<AdminObjectLink> MemberOf,
    bool MemberOfTruncated,
    AdminObjectLink? PrimaryGroup = null,
    AdminGroupInfo? Group = null,
    AdminComputerInfo? Computer = null,
    AdminContainerInfo? Container = null);

/// <summary>Payload of <see cref="AdminObjectOperations.Members"/>.</summary>
/// <param name="Query">Only members whose name contains this text.</param>
public sealed record AdminMembersRequest(SessionRequest Session, string Target, string? Query = null, int Page = 0, int PageSize = AdminMembersRequest.DefaultPageSize)
{
    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 100;
    public const int MaxQueryLength = 128;
}

/// <summary>Payload of <see cref="AdminObjectOperations.ChangeMembership"/>: every member is added to (or removed from) every group.</summary>
public sealed record AdminMembershipChangeRequest(SessionRequest Session, IReadOnlyList<string> Groups, IReadOnlyList<string> Members, bool Add)
{
    public const int MaxGroups = 50;
    public const int MaxMembers = 100;
}

/// <summary>What happened to each group.</summary>
public sealed record AdminMembershipChangeResult(IReadOnlyList<AdminMembershipOutcome> Groups);

/// <param name="Done">Every member was added or removed.</param>
/// <param name="PartlyDone">Not done, but some members were added or removed (others were taken out or put back again, or a removal stopped part way), so the group did change.</param>
public sealed record AdminMembershipOutcome(Guid Group, string Name, bool Done, string? ErrorCode = null, string? ErrorMessage = null, bool PartlyDone = false);

/// <summary>How an attribute's values are stored, from its attributeSyntax and oMSyntax in the schema.</summary>
public enum AdminAttributeSyntax
{
    Text,
    Number,
    LargeNumber,
    Boolean,
    GeneralizedTime,
    UtcTime,
    DistinguishedName,
    ObjectIdentifier,
    OctetString,
    Sid,
    SecurityDescriptor,
    DnWithBinary,
    DnWithString,
    Other,
}

/// <summary>How a value is best shown, on top of its syntax.</summary>
public enum AdminAttributeFormat
{
    None,

    /// <summary>A large integer holding a Windows FILETIME (100 ns since 1601, UTC); 0 and 9223372036854775807 mean never.</summary>
    FileTime,

    /// <summary>A large integer holding a negative interval in 100 ns units (for example maxPwdAge).</summary>
    Interval,

    /// <summary>An integer whose bits have names (see Ship.Core.Directory.DirectoryFlags).</summary>
    Flags,
    Sid,
    UniqueId,
}

/// <summary>One value as text.</summary>
/// <param name="Text">
/// The value as it is edited and removed: the text, number, TRUE/FALSE or time as stored; the DN of a DN value; a SID or GUID
/// decoded; binary as hex (only the first bytes when <see cref="Length"/> is larger).
/// </param>
/// <param name="Link">For DN values, the objectGUID of the object it names.</param>
/// <param name="Length">For binary values, the full length in bytes.</param>
public sealed record AdminAttributeValue(string Text, Guid? Link = null, int? Length = null);

/// <summary>One attribute of an object, set or not.</summary>
/// <param name="IsLoaded">False for attributes whose values SHIP doesn't read (secrets, permissions, most constructed attributes).</param>
/// <param name="ValuesTruncated">More values exist than are shown.</param>
/// <param name="ReadOnlyReason">Why it can't be edited here, when <see cref="IsWritable"/> is false.</param>
/// <param name="NeedsRecentSignIn">Changing it needs a recent sign-in (delegation, SPNs, account flags and the like).</param>
public sealed record AdminAttributeRow(
    string Name,
    AdminAttributeSyntax Syntax,
    AdminAttributeFormat Format,
    bool IsSingleValued,
    bool IsRequired,
    IReadOnlyList<AdminAttributeValue> Values,
    bool ValuesTruncated,
    bool IsLoaded,
    bool IsWritable,
    string? ReadOnlyReason,
    bool NeedsRecentSignIn,
    long? RangeLower = null,
    long? RangeUpper = null);

/// <param name="EditingNote">Why nothing can be edited, when that's the case for the whole object.</param>
public sealed record AdminAttributeSheet(
    AdminObjectSummary Target,
    bool IsCritical,
    string? EditingNote,
    IReadOnlyList<AdminAttributeRow> Attributes);

/// <summary>
/// A change to one attribute: the exact values to remove (as shown in the sheet) and the values to add. Replacing a
/// single value is removing the old one and adding the new one, so a change made meanwhile by someone else is refused
/// instead of overwritten. For DN-valued attributes, added values are objectGUIDs.
/// </summary>
public sealed record AdminAttributeEdit(string Name, IReadOnlyList<string> Remove, IReadOnlyList<string> Add)
{
    public override string ToString() => $"{nameof(AdminAttributeEdit)} {{ Name = {Name}, Remove = {Remove?.Count ?? 0} value(s), Add = {Add?.Count ?? 0} value(s) }}";
}

/// <summary>Payload of <see cref="AdminObjectOperations.ChangeAttributes"/>: all changes apply together or not at all.</summary>
/// <param name="ConfirmSelfLockout">
/// The admin confirmed a change to their own account that could lock them out, after
/// <see cref="AdminErrorCodes.SelfLockoutUnconfirmed"/> explained why.
/// </param>
public sealed record AdminAttributeChangeRequest(SessionRequest Session, string Target, IReadOnlyList<AdminAttributeEdit> Changes, bool ConfirmSelfLockout = false)
{
    public const int MaxChanges = 50;
    public const int MaxValues = 500;
    public const int MaxValueLength = 32 * 1024;

    public override string ToString() => $"{nameof(AdminAttributeChangeRequest)} {{ Target = {Target}, Changes = [{string.Join(", ", Changes?.Select(change => change?.Name) ?? [])}] }}";
}
