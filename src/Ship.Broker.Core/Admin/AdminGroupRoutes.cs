using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Whether the acting admin would still be in the admin group (<see cref="AdminPolicy.Group"/>) after a change that removes
/// memberships (a member from a group, a group from a group) or groups (deleting one, or an OU holding one). It follows the
/// admin's membership the way their token does: their own memberOf and primary group, then each security group's memberOf
/// (distribution groups never count), read as the admin, up to <see cref="MaxGroups"/> groups. The answer is null when that
/// can't be told for sure (memberOf hidden, cut short or unreadable, a group whose type can't be read, a link without its
/// objectGUID, too many groups, or no route visible even before the change), and callers refuse unless it's true.
/// </summary>
public sealed class AdminGroupRoutes(AdminObjects objects, IOptionsMonitor<AdminPolicy> policy)
{
    /// <summary>The most groups followed before the answer counts as unknown.</summary>
    public const int MaxGroups = 500;

    /// <summary>
    /// The most objects read in one check (both walks together), whatever they turn out to be (distribution groups and ones
    /// that can't be read count too); after that the answer is unknown.
    /// </summary>
    public const int MaxLookups = 500;

    /// <summary>The most memberOf values read of one object; an object in more counts as cut short, so unknown.</summary>
    private const int MaxLinks = 1000;

    private static readonly string[] Attributes = ["objectGUID", "objectClass", "sAMAccountName", "memberOf", "primaryGroupID", "groupType"];

    /// <summary>groupType's security-enabled bit: only security groups go in a token, so only they make a route.</summary>
    private const long SecurityEnabled = 0x80000000;

    /// <summary>A membership the change removes: <paramref name="Member"/> stops being in <paramref name="Group"/>.</summary>
    public readonly record struct Edge(Guid Member, Guid Group);

    /// <summary>
    /// True when the admin is in the admin group now through a route SHIP can see, and still would be with
    /// <paramref name="removedEdges"/> and the groups in <paramref name="removedGroups"/> (by objectGUID) gone; false when
    /// they'd be out; null when it can't be told. The admin group is the one configured now (<see cref="AdminPolicy.Group"/>),
    /// and callers (all under the <see cref="Operations.DirectoryWriteLock"/>) check against what the last Settings change published.
    /// </summary>
    public async Task<bool?> KeepsAdminAsync(
        AdminSession admin, IReadOnlyCollection<Edge> removedEdges, IReadOnlySet<Guid>? removedGroups, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(removedEdges);
        var group = policy.CurrentValue.Group?.Trim();
        if (string.IsNullOrEmpty(group) || objects.Rules.NeverRead.Contains("memberOf"))
        {
            return null;
        }

        var graph = new Graph(objects, admin);
        if (await graph.ReachesAsync(group, [], null, cancellationToken) != true)
        {
            // No route visible even as things are: nothing about the change can be told.
            return null;
        }

        return await graph.ReachesAsync(group, removedEdges, removedGroups, cancellationToken);
    }

    /// <summary>
    /// For each account by SID: true when it's the admin group or a security group in it, directly or through other
    /// security groups (so it can be an admin's route into the console); false when it's something else (a user, a computer,
    /// a distribution group, or a group that doesn't lead there); null when that can't be told. The accounts share one
    /// walk's reads (and its limit of <see cref="MaxLookups"/>, after which the rest are unknown); keyed by the SIDs as given.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, bool?>> AreRoutesAsync(AdminSession admin, IEnumerable<string> sids, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(sids);
        var answers = new Dictionary<string, bool?>(StringComparer.OrdinalIgnoreCase);
        var group = policy.CurrentValue.Group?.Trim();
        var known = !string.IsNullOrEmpty(group) && !objects.Rules.NeverRead.Contains("memberOf");
        var graph = new Graph(objects, admin);
        foreach (var sid in sids)
        {
            ArgumentException.ThrowIfNullOrEmpty(sid);
            if (!answers.ContainsKey(sid))
            {
                answers[sid] = known ? await graph.FromGroupAsync(sid, group!, cancellationToken) : null;
            }
        }

        return answers;
    }

    /// <summary>
    /// Whether adding a member to <paramref name="group"/> can make someone a SHIP admin: it's the admin group or a security
    /// group in it, directly or through others. A group that can't be told either way counts as one. Callers ask for a fresh
    /// sign-in for these whatever <see cref="AdminPolicy.RequireFreshSignIn"/> says.
    /// </summary>
    public async Task<bool> AddsAdminsAsync(AdminSession admin, AdminObjectState group, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(group);
        return policy.CurrentValue.IsAdminGroup(group.Details.Summary.SamAccountName, group.Entry.DistinguishedName) ||
            group.Details.Sid is not { } sid || (await AreRoutesAsync(admin, [sid], cancellationToken))[sid] != false;
    }

    /// <summary>
    /// Whether being in <paramref name="group"/> puts someone in one of <paramref name="targets"/> (names or DNs), directly or
    /// through other security groups. A group that can't be told either way counts as one that does.
    /// </summary>
    public async Task<bool> LeadsToAsync(AdminSession admin, AdminObjectState group, IEnumerable<string> targets, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(group);
        ArgumentNullException.ThrowIfNull(targets);
        var graph = new Graph(objects, admin);
        foreach (var target in targets.Select(target => target?.Trim()).Where(target => !string.IsNullOrEmpty(target)))
        {
            if (group.Details.Sid is not { } sid || objects.Rules.NeverRead.Contains("memberOf") ||
                await graph.FromGroupAsync(sid, target!, cancellationToken) != false)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Whether being directly in any of <paramref name="groups"/> (objectGUIDs or SIDs) can make someone a SHIP admin: one of
    /// them is the admin group or a security group in it, or that can't be told.
    /// </summary>
    public async Task<bool> AnyLeadsToAdminsAsync(AdminSession admin, IReadOnlyCollection<string> groups, CancellationToken cancellationToken) =>
        (await AreRoutesAsync(admin, groups, cancellationToken)).Values.Any(route => route != false);

    /// <summary>
    /// Whether <paramref name="group"/> is in the admin group or a security group in it, so making it a security group would
    /// make its members SHIP admins. Counts as yes when its memberships can't all be read.
    /// </summary>
    public async Task<bool> IsInsideAdminsAsync(AdminSession admin, AdminObjectState group, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(group);
        var parents = group.Entry.Texts("memberOf").Select(AdminObjectText.ParseLink).ToList();
        return objects.Rules.NeverRead.Contains("memberOf") || group.Entry.IsTruncated("memberOf") || parents.Any(parent => parent.Id is null) ||
            await AnyLeadsToAdminsAsync(admin, [.. parents.Select(parent => parent.Id!.Value.ToString("D"))], cancellationToken);
    }

    /// <summary>The admin's groups as read during one check, each read once.</summary>
    private sealed class Graph(AdminObjects objects, AdminSession admin)
    {
        private readonly Dictionary<string, AdminEntry?> _read = new(StringComparer.OrdinalIgnoreCase);
        private int _lookups;
        private bool _exhausted;

        public async Task<bool?> FromGroupAsync(string sid, string adminGroup, CancellationToken cancellationToken)
        {
            if (await ReadAsync(sid, cancellationToken) is not { } start || AdminObjects.Id(start) is null)
            {
                return null;
            }

            // Only a group can be a route; users and computers have no groupType.
            if (start.Number("groupType") is not { } groupType)
            {
                return start.Texts("objectClass").Contains("group", StringComparer.OrdinalIgnoreCase) ? null : false;
            }

            if ((groupType & SecurityEnabled) == 0)
            {
                return false;
            }

            return IsAdminGroup(start, adminGroup) ? true : await ReachesAsync(adminGroup, [], null, cancellationToken, sid);
        }

        public async Task<bool?> ReachesAsync(
            string adminGroup, IReadOnlyCollection<Edge> removedEdges, IReadOnlySet<Guid>? removedGroups, CancellationToken cancellationToken, string? from = null)
        {
            if (_exhausted || await ReadAsync(from ?? admin.Account.Sid, cancellationToken) is not { } start || AdminObjects.Id(start) is not { } startId)
            {
                return null;
            }

            var unknown = false;
            var visited = new HashSet<Guid> { startId };
            var queue = new Queue<(AdminEntry Entry, Guid Id)>();
            queue.Enqueue((start, startId));
            while (queue.Count > 0)
            {
                var (entry, id) = queue.Dequeue();
                if (entry.IsTruncated("memberOf"))
                {
                    unknown = true;
                }

                var parents = new List<string>();
                foreach (var link in entry.Texts("memberOf").Select(AdminObjectText.ParseLink))
                {
                    if (link.Id is { } parent)
                    {
                        parents.Add(parent.ToString("D"));
                    }
                    else
                    {
                        unknown = true;
                    }
                }

                // The account's primary group counts too (memberOf never lists it); groups have none.
                if (id == startId && entry.Number("primaryGroupID") is { } rid && admin.Account.Sid.LastIndexOf('-') is var dash and > 0)
                {
                    parents.Add($"{admin.Account.Sid[..dash]}-{rid}");
                }

                foreach (var key in parents)
                {
                    if (await ReadAsync(key, cancellationToken) is not { } parent || AdminObjects.Id(parent) is not { } parentId)
                    {
                        if (_exhausted)
                        {
                            return null;
                        }

                        unknown = true;
                        continue;
                    }

                    if (removedEdges.Contains(new Edge(id, parentId)) || removedGroups?.Contains(parentId) == true || !visited.Add(parentId))
                    {
                        continue;
                    }

                    // A distribution group never puts anyone in a token, even nested in a security group: a dead end.
                    if (parent.Number("groupType") is not { } groupType)
                    {
                        unknown = true;
                        continue;
                    }

                    if ((groupType & SecurityEnabled) == 0)
                    {
                        continue;
                    }

                    if (IsAdminGroup(parent, adminGroup))
                    {
                        return true;
                    }

                    if (visited.Count > MaxGroups)
                    {
                        return null;
                    }

                    queue.Enqueue((parent, parentId));
                }
            }

            return unknown ? null : false;
        }

        private async Task<AdminEntry?> ReadAsync(string key, CancellationToken cancellationToken)
        {
            if (!_read.TryGetValue(key, out var entry))
            {
                // Every read counts, before it's made, so nothing in the graph can make a check do unbounded work.
                if (_lookups >= MaxLookups)
                {
                    _exhausted = true;
                    return null;
                }

                _lookups++;
                entry = AdminTarget.Parse(key) is { } target
                    ? await objects.ReadInDomainAsync(admin.Account, target, Attributes, MaxLinks, cancellationToken)
                    : null;
                _read[key] = entry;
            }

            return entry;
        }

        private static bool IsAdminGroup(AdminEntry group, string configured) => AdminPolicy.Names(configured, group.Text("sAMAccountName"), group.DistinguishedName);
    }
}
