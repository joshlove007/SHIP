using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The directory side of groups, computers, OUs and the attribute editor. It only reads and writes raw entries: what is
/// read, what it means and what may be changed is decided by the broker core. Everything runs as the admin (S4U), and
/// DN-valued attributes come back in extended form (<c>&lt;GUID=...&gt;;&lt;SID=...&gt;;CN=...</c>) so links carry the
/// objectGUID the portal uses.
/// </summary>
public interface IAdminObjectDirectory
{
    /// <summary>
    /// False where groups, computers, OUs, the tree and the attribute editor can't be offered safely (direct LDAP mode, which
    /// can't act as the admin); every one of their operations is then refused before the directory is asked.
    /// </summary>
    bool IsAvailable => true;

    /// <summary>
    /// True where only part of that is offered: browsing and searching the tree, reading groups, OUs and accounts, changing group
    /// membership and creating objects (<see cref="AdminObjects.LimitedOperations"/>), and nothing else. For a directory
    /// connection that works through one service account (the Linux broker), where the attribute editor, permissions,
    /// history and the like can't be offered safely but the day-to-day group and account work can. Ignored where
    /// <see cref="IsAvailable"/> is true; every other object operation is refused before the directory is asked.
    /// </summary>
    bool IsLimited => false;

    /// <summary>
    /// Whether the connection refuses to change this group's members whoever asks, beyond what the directory marks protected
    /// (the Linux broker's <c>DirectLdap:ProtectedGroups</c>). What can't be told counts as refused.
    /// </summary>
    Task<bool> RefusesMembershipAsync(DirectoryAccount admin, Guid group, CancellationToken cancellationToken) => Task.FromResult(false);

    /// <summary>
    /// One object by objectGUID or SID (null: the domain itself), with <paramref name="attributes"/>. Attributes with more
    /// values than one LDAP answer holds are read in ranges, up to <paramref name="maxValues"/> values each. Null when the
    /// object doesn't exist or the admin can't see it.
    /// </summary>
    Task<AdminEntry?> ReadAsync(DirectoryAccount admin, AdminTarget? target, IReadOnlyCollection<string> attributes, int maxValues, CancellationToken cancellationToken);

    /// <summary>Up to <see cref="AdminEntrySearch.MaxEntries"/> entries matching the search; <see cref="AdminEntryPage.More"/> when there were more.</summary>
    Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, AdminEntrySearch search, CancellationToken cancellationToken);

    /// <summary>The attribute and class definitions of the schema, as the admin can read them.</summary>
    Task<DirectorySchema> ReadSchemaAsync(DirectoryAccount admin, CancellationToken cancellationToken);

    /// <summary>
    /// Whether the object's permissions deny Everyone the right to delete it (ADUC's "Protect object from accidental
    /// deletion"). Null when the admin can't read them.
    /// </summary>
    Task<bool?> IsProtectedFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken);

    /// <summary>
    /// Applies all <paramref name="modifications"/> to one object in a single LDAP modify, which Active Directory applies
    /// atomically. With <paramref name="permissive"/>, adding a value that's there or removing one that isn't is not an error
    /// (for group membership).
    /// </summary>
    Task<AdminChangeOutcome> ModifyAsync(DirectoryAccount admin, Guid target, IReadOnlyList<AdminModification> modifications, bool permissive, CancellationToken cancellationToken);
}

/// <summary>A search as the directory runs it. <see cref="LdapFilter"/> is built (and escaped) by the broker, never by the portal.</summary>
/// <param name="Base">The container to search; null for the domain.</param>
/// <param name="Subtree">The whole subtree, or only the base's direct children.</param>
/// <param name="Ids">For looking up known objects by objectGUID (the filter matches exactly these).</param>
public sealed record AdminEntrySearch(
    Guid? Base,
    bool Subtree,
    AdminObjectFilter Kind,
    string Text,
    bool ContainersOnly,
    bool Advanced,
    IReadOnlyList<Guid>? Ids,
    string LdapFilter,
    IReadOnlyList<string> Attributes,
    int MaxEntries)
{
    /// <summary>When set, only direct members of the group with this DN match (<see cref="LdapFilter"/> says so too, with memberOf).</summary>
    public string? MemberOfDn { get; init; }
}

public sealed record AdminEntryPage(IReadOnlyList<AdminEntry> Entries, bool More);

/// <summary>
/// Values to remove and to add for one attribute, as LDAP sends them. With <see cref="Replace"/>, the attribute's values are
/// replaced by <see cref="Add"/> instead (for attributes such as pwdLastSet that only take a write of a special value).
/// </summary>
public sealed record AdminModification(string Name, IReadOnlyList<byte[]> Remove, IReadOnlyList<byte[]> Add, bool Replace = false)
{
    public override string ToString() => $"{nameof(AdminModification)} {{ Name = {Name}, Remove = {Remove.Count}, Add = {Add.Count}, Replace = {Replace} }}";
}
