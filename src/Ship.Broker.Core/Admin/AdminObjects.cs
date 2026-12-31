using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>An object read for an action: the entry as the directory returned it, and what the broker made of it.</summary>
public sealed record AdminObjectState(AdminEntry Entry, AdminObjectDetails Details)
{
    public Guid Id => Details.Summary.Id;

    /// <summary>How the audit log names the object.</summary>
    public string Label => $"{Details.Summary.SamAccountName ?? Details.Summary.Name} ({Id:D})";
}

/// <summary>
/// Reads directory objects as the admin and turns raw entries into what the console shows: summaries for lists, details,
/// a container's children and a group's members.
/// </summary>
public sealed partial class AdminObjects(IAdminObjectDirectory directory, AdminReadRules rules, ILogger<AdminObjects> logger)
{
    public const string UnavailableMessage =
        "Groups, computers, OUs and the attribute editor need the SHIP broker on a domain controller. In direct LDAP mode SHIP can't act as you, so they aren't offered.";

    /// <summary>A list looks at no more than this many objects; broader ones have to be narrowed down.</summary>
    public const int MaxScanned = 2000;

    /// <summary>The most values read of a multi-valued attribute such as member or memberOf.</summary>
    public const int MaxValues = 5000;

    internal static IReadOnlyList<string> SummaryAttributes { get; } =
    [
        "objectGUID", "objectClass", "objectSid", "name", "displayName", "sAMAccountName", "userPrincipalName", "description",
        "userAccountControl", "adminCount", "groupType", "dNSHostName", "isCriticalSystemObject", "mail",
    ];

    internal static IReadOnlyList<string> DetailAttributes { get; } =
    [
        .. SummaryAttributes, "managedBy", "whenCreated", "whenChanged", "memberOf", "primaryGroupID", "member", "info",
        "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp", "location", "pwdLastSet",
    ];

    public IAdminObjectDirectory Directory => directory;

    // The domain's own DN, read once (it never changes while the broker runs).
    private string? _domainDn;

    /// <summary>
    /// The operations a limited directory connection (<see cref="IAdminObjectDirectory.IsLimited"/>) still offers: looking around
    /// (the tree, search, one object, a group's members, whether a group gives admin rights), changing group membership, and creating objects. Everything else that
    /// needs the object side (the attribute editor, history, permissions, copy, rename, move, delete, queries, import, stale accounts,
    /// password policies) is refused.
    /// </summary>
    public static IReadOnlySet<string> LimitedOperations { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        AdminObjectOperations.Children,
        AdminObjectOperations.Search,
        AdminObjectOperations.Get,
        AdminObjectOperations.Members,
        AdminObjectOperations.ChangeMembership,
        AdminObjectOperations.LeadsToAdmins,
        AdminCreateOperations.Options,
        AdminCreateOperations.CheckNames,
        AdminCreateOperations.Create,
    };

    /// <summary>Whether this directory connection offers groups, computers, OUs, the tree and the attribute editor (<see cref="IAdminObjectDirectory.IsAvailable"/>).</summary>
    public bool IsAvailable => directory.IsAvailable;

    /// <summary>Whether it offers only <see cref="LimitedOperations"/> of them (<see cref="IAdminObjectDirectory.IsLimited"/>), which is nothing where all are offered.</summary>
    public bool IsLimited => !IsAvailable && directory.IsLimited;

    /// <summary>The refusal, logged, for an object operation where they aren't offered; null where they are.</summary>
    public BrokerResponse? Unavailable(BrokerRequest request, AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        if (IsAvailable || (IsLimited && LimitedOperations.Contains(request.Operation)))
        {
            return null;
        }

        return NotOffered(request, admin);
    }

    /// <summary>The refusal, logged, of something this directory connection doesn't offer.</summary>
    internal BrokerResponse NotOffered(BrokerRequest request, AdminSession admin)
    {
        LogUnavailable(logger, admin.Account.SamAccountName, request.Operation);
        return BrokerResponse.Fail(request.Id, AdminErrorCodes.ObjectsUnavailable, UnavailableMessage);
    }

    public AdminReadRules Rules => rules;

    // Built on every read so attributes the policy hides are never requested.
    private IReadOnlyList<string> Summary => rules.Without(SummaryAttributes);

    /// <summary>An object's details as the admin can read them, or null when it doesn't exist or is hidden.</summary>
    public async Task<AdminObjectState?> ReadAsync(DirectoryAccount admin, AdminTarget? target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (await ReadInDomainAsync(admin, target, rules.Without(DetailAttributes), MaxValues, cancellationToken) is not { } entry ||
            ToSummary(entry) is not { } summary)
        {
            return null;
        }

        var sid = AdminObjectText.SidText(entry.Bytes("objectSid"));
        AuditScope.AddTarget(summary.Id, sid);
        var details = new AdminObjectDetails(
            summary,
            sid,
            entry.Texts("objectClass"),
            entry.Text("managedBy") is { } managedBy ? AdminObjectText.ParseLink(managedBy) : null,
            AdminObjectText.GeneralizedTime(entry.Text("whenCreated")),
            AdminObjectText.GeneralizedTime(entry.Text("whenChanged")),
            AdminObjectText.IsCriticalObject(summary.Kind, entry.DistinguishedName, sid, summary.SamAccountName, entry.Number("userAccountControl"),
                DirectoryText.AccountAttributeText.IsCriticalSystemObject(entry.Text("isCriticalSystemObject"))),
            [.. entry.Texts("memberOf").Select(AdminObjectText.ParseLink).OrderBy(link => link.Name, StringComparer.CurrentCultureIgnoreCase)],
            entry.IsTruncated("memberOf"));

        details = summary.Kind switch
        {
            AdminObjectKind.Group => details with
            {
                Group = new AdminGroupInfo(
                    AdminObjectText.GroupScope(entry.Number("groupType") ?? 0),
                    AdminObjectText.IsSecurityGroup(entry.Number("groupType") ?? 0),
                    entry.Number("groupType") ?? 0,
                    entry.Text("mail"),
                    entry.Text("info"),
                    entry.Raw("member").Count,
                    entry.IsTruncated("member"),
                    await directory.RefusesMembershipAsync(admin, summary.Id, cancellationToken)),
            },
            AdminObjectKind.Computer or AdminObjectKind.ServiceAccount => details with
            {
                Computer = new AdminComputerInfo(
                    entry.Text("dNSHostName"),
                    entry.Text("operatingSystem"),
                    entry.Text("operatingSystemVersion"),
                    AdminObjectText.FileTime(entry.Number("lastLogonTimestamp")),
                    entry.Text("location"),
                    AdminObjectText.FileTime(entry.Number("pwdLastSet")),
                    ((entry.Number("userAccountControl") ?? 0) & 0x2000) != 0),
            },
            AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container => details with
            {
                Container = new AdminContainerInfo(await directory.IsProtectedFromDeletionAsync(admin, summary.Id, cancellationToken)),
            },
            _ => details,
        };

        if (sid is not null && entry.Number("primaryGroupID") is { } rid && sid.LastIndexOf('-') is var dash and > 0 &&
            AdminTarget.Parse($"{sid[..dash]}-{rid}") is { } primary &&
            await ReadInDomainAsync(admin, primary, rules.Without(["objectGUID", "name"]), 1, cancellationToken) is { } group)
        {
            details = details with { PrimaryGroup = new AdminObjectLink(Id(group), group.Text("name") ?? AdminObjectText.ParseLink(group.DistinguishedName).Name, group.DistinguishedName) };
        }

        return new AdminObjectState(entry, details);
    }

    /// <summary>One page of a container's children (or the domain's, when <paramref name="parent"/> is null), containers first.</summary>
    public async Task<AdminObjectList?> ChildrenAsync(
        DirectoryAccount admin, AdminTarget? parent, bool containersOnly, bool advanced, string text, int page, int pageSize, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (await ReadInDomainAsync(admin, parent, Summary, MaxValues, cancellationToken) is not { } parentEntry || ToSummary(parentEntry) is not { } parentSummary)
        {
            return null;
        }

        var search = new AdminEntrySearch(parentSummary.Id, false, AdminObjectFilter.Any, text, containersOnly, advanced, null,
            AdminObjectText.Filter(AdminObjectFilter.Any, text, containersOnly, advanced, rules.NeverRead), Summary, MaxScanned);
        var found = await SearchInDomainAsync(admin, search, cancellationToken);
        var sorted = found.Entries.Select(ToSummary).OfType<AdminObjectSummary>()
            .OrderBy(item => AdminObjectText.IsContainer(item.Kind) ? 0 : 1)
            .ThenBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        return Page(parentSummary, sorted, page, pageSize, found.More);
    }

    /// <summary>One page of a search of the whole domain, by name; with <paramref name="advanced"/> off, without what ADUC only shows with Advanced Features.</summary>
    public async Task<AdminObjectList> SearchAsync(DirectoryAccount admin, AdminObjectFilter kind, string text, int page, int pageSize, bool advanced, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var search = new AdminEntrySearch(null, true, kind, text, false, advanced, null,
            AdminObjectText.Filter(kind, text, containersOnly: false, advanced, rules.NeverRead), Summary, MaxScanned);
        var found = await SearchInDomainAsync(admin, search, cancellationToken);
        var sorted = found.Entries.Select(ToSummary).OfType<AdminObjectSummary>()
            .OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(item => item.DistinguishedName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return Page(null, sorted, page, pageSize, found.More);
    }

    /// <summary>
    /// One page of a group's direct members, sorted and filtered by name. The member list is read in ranges (so groups with
    /// thousands of members work) up to <see cref="MaxValues"/>; only the members on the page are looked up. When the group
    /// has more members than that, a filter searches the domain for its members by name instead (memberOf, as the admin), so
    /// it finds the ones beyond the list too, and no total is given for the unfiltered list, which is only the first part.
    /// </summary>
    public async Task<AdminObjectList> MembersAsync(DirectoryAccount admin, AdminObjectState group, string text, int page, int pageSize, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(group);
        var truncated = group.Entry.IsTruncated("member");
        if (truncated && text.Length > 0)
        {
            var dn = group.Entry.DistinguishedName;
            var search = new AdminEntrySearch(null, true, AdminObjectFilter.Any, text, false, true, null,
                $"(&(memberOf={LdapFilter.Escape(dn)}){AdminObjectText.Filter(AdminObjectFilter.Any, text, containersOnly: false, advanced: true, rules.NeverRead)})",
                Summary, MaxScanned) { MemberOfDn = dn };
            var found = await SearchInDomainAsync(admin, search, cancellationToken);
            var sorted = found.Entries.Select(ToSummary).OfType<AdminObjectSummary>()
                .OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase)
                .ThenBy(item => item.DistinguishedName, StringComparer.OrdinalIgnoreCase)
                .ToList();
            return Page(group.Details.Summary, sorted, page, pageSize, found.More);
        }

        var links = group.Entry.Texts("member").Select(AdminObjectText.ParseLink)
            .Where(link => text.Length == 0 || link.Name.Contains(text, StringComparison.CurrentCultureIgnoreCase))
            .OrderBy(link => link.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        var onPage = links.Skip(page * pageSize).Take(pageSize).ToList();
        var resolved = await ResolveAsync(admin, [.. onPage.Select(link => link.Id).OfType<Guid>()], cancellationToken);
        var items = onPage.Select(link => link.Id is { } id && resolved.TryGetValue(id, out var summary)
            ? summary
            : new AdminObjectSummary(link.Id ?? Guid.Empty, AdminObjectKind.Other, link.Name, link.DistinguishedName, AdminDirectoryText.ContainerPath(link.DistinguishedName))).ToList();
        // Only the first members were read, so their count isn't the group's.
        return new AdminObjectList(group.Details.Summary, items, page, pageSize, links.Count > (page + 1) * pageSize, truncated, truncated ? null : links.Count);
    }

    /// <summary>Summaries of known objects, by objectGUID. Objects the admin can't see are left out.</summary>
    public async Task<IReadOnlyDictionary<Guid, AdminObjectSummary>> ResolveAsync(DirectoryAccount admin, IReadOnlyList<Guid> ids, CancellationToken cancellationToken)
    {
        if (ids.Count == 0)
        {
            return new Dictionary<Guid, AdminObjectSummary>();
        }

        var search = new AdminEntrySearch(null, true, AdminObjectFilter.Any, string.Empty, false, true, ids, AdminObjectText.GuidFilter(ids), Summary, ids.Count);
        var found = await SearchInDomainAsync(admin, search, cancellationToken);
        return found.Entries.Select(ToSummary).OfType<AdminObjectSummary>().Where(summary => ids.Contains(summary.Id)).DistinctBy(summary => summary.Id).ToDictionary(summary => summary.Id);
    }

    /// <summary>
    /// One object, only when it's in the domain's own naming context (<see cref="AdminDirectoryText.IsInDomainNamingContext"/>):
    /// an objectGUID or SID that names something in the Configuration, Schema or DNS partitions (or another domain) reads as
    /// not found, so nothing there is shown, listed or changed. Every read, search and change of the console goes through this.
    /// </summary>
    public async Task<AdminEntry?> ReadInDomainAsync(
        DirectoryAccount admin, AdminTarget? target, IReadOnlyCollection<string> attributes, int maxValues, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (await directory.ReadAsync(admin, target, attributes, maxValues, cancellationToken) is not { } entry)
        {
            return null;
        }

        if (target is null)
        {
            _domainDn ??= entry.DistinguishedName;
            return entry;
        }

        return await DomainDnAsync(admin, cancellationToken) is { } domain && IsInDomain(entry, domain) ? entry : null;
    }

    /// <summary>A search as the admin, with anything outside the domain's own naming context left out (see <see cref="ReadInDomainAsync"/>).</summary>
    public async Task<AdminEntryPage> SearchInDomainAsync(DirectoryAccount admin, AdminEntrySearch search, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(search);
        var found = await directory.SearchAsync(admin, search, cancellationToken);
        if (await DomainDnAsync(admin, cancellationToken) is not { } domain)
        {
            return new AdminEntryPage([], false);
        }

        return found with { Entries = [.. found.Entries.Where(entry => IsInDomain(entry, domain))] };
    }

    private async Task<string?> DomainDnAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        if (_domainDn is null && await directory.ReadAsync(admin, null, ["objectGUID"], 1, cancellationToken) is { } domain)
        {
            _domainDn = domain.DistinguishedName;
        }

        return _domainDn;
    }

    private static bool IsInDomain(AdminEntry entry, string domainDn) => AdminDirectoryText.IsInDomainNamingContext(entry.DistinguishedName, domainDn);

    /// <summary>The objectGUID of an entry, or null when it wasn't read.</summary>
    public static Guid? Id(AdminEntry entry) => entry?.Bytes("objectGUID") is { Length: 16 } bytes ? new Guid(bytes) : null;

    /// <summary>A list entry for an object, or null when the entry has no objectGUID (it wasn't readable).</summary>
    public static AdminObjectSummary? ToSummary(AdminEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (Id(entry) is not { } id)
        {
            return null;
        }

        var kind = AdminObjectText.KindOf(entry.Texts("objectClass"));
        var flags = entry.Number("userAccountControl");
        // The domain reads as its DNS name (example.test), the way ADUC shows it at the top of the tree.
        var name = kind == AdminObjectKind.Domain ? AdminDirectoryText.ContainerPath(entry.DistinguishedName)
            : (kind == AdminObjectKind.User ? entry.Text("displayName") : null) ?? entry.Text("name") ?? AdminObjectText.ParseLink(entry.DistinguishedName).Name;
        if (name.Length == 0)
        {
            name = entry.DistinguishedName;
        }

        return new AdminObjectSummary(
            id,
            kind,
            name,
            entry.DistinguishedName,
            AdminDirectoryText.ContainerPath(entry.DistinguishedName),
            entry.Text("sAMAccountName"),
            entry.Text("description"),
            kind switch
            {
                AdminObjectKind.User => entry.Text("userPrincipalName"),
                AdminObjectKind.Computer or AdminObjectKind.ServiceAccount => entry.Text("dNSHostName"),
                AdminObjectKind.Group => AdminObjectText.DescribeGroup(entry.Number("groupType") ?? 0),
                AdminObjectKind.Contact => entry.Text("mail"),
                _ => null,
            },
            kind is AdminObjectKind.User or AdminObjectKind.Computer or AdminObjectKind.ServiceAccount && flags is { } uac ? (uac & 0x2) == 0 : null,
            DirectoryText.AccountAttributeText.IsProtected(entry.Text("adminCount")));
    }

    private static AdminObjectList Page(AdminObjectSummary? parent, List<AdminObjectSummary> sorted, int page, int pageSize, bool truncated)
    {
        var skip = page * pageSize;
        return new AdminObjectList(parent, [.. sorted.Skip(skip).Take(pageSize)], page, pageSize, sorted.Count > skip + pageSize, truncated, truncated ? null : sorted.Count);
    }

    [LoggerMessage(EventId = 7104, Level = LogLevel.Warning, Message = "Admin {Admin}: {Operation} refused: groups, computers, OUs and the attribute editor aren't offered with this directory connection (direct LDAP mode).")]
    private static partial void LogUnavailable(ILogger logger, string admin, string operation);
}
