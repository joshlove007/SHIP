using Ship.Channel;

namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>
/// What one app sees of the directory right now: its people and groups, worked out from a full read (see
/// <see cref="IDirectoryFeedSource"/>) and the app's <see cref="DirectoryFeedScope"/>. Pure: the same inputs always give the same items.
/// </summary>
internal static class DirectoryFeedModel
{
    private const string Krbtgt = "krbtgt";

    /// <summary>The items, by objectGUID, and the ids that exist in the directory (to tell a deletion from leaving the scope).</summary>
    public sealed record Result(IReadOnlyDictionary<Guid, DirectoryFeedItem> Items, IReadOnlySet<Guid> ExistingUsers, IReadOnlySet<Guid> ExistingGroups);

    /// <param name="kindOf">A user's kind (C24 1.1), null for a person; without it everyone is sent as a person.</param>
    public static Result Compute(IReadOnlyList<FeedSourceUser> users, IReadOnlyList<FeedSourceGroup> groups, DirectoryFeedScope scope, Func<FeedSourceUser, string?>? kindOf = null)
    {
        var usersById = users.GroupBy(user => user.Id).ToDictionary(group => group.Key, group => group.First());
        var groupsById = WithPrimaryMembers(usersById.Values, groups);

        var inScope = scope.Everyone ? usersById.Keys.ToHashSet() : PeopleOf(scope.AllowedGroups, usersById, groupsById);
        // Nor the built-in Administrator and Guest, by their SIDs (names can be changed).
        // Nor the accounts "Connect an app" makes, which are apps' and not people's: SHIP signs none of them in.
        inScope.RemoveWhere(id => usersById[id].AppAccount || IsBuiltIn(usersById[id].Sid) || string.Equals(usersById[id].SamAccountName, Krbtgt, StringComparison.OrdinalIgnoreCase));

        var items = new Dictionary<Guid, DirectoryFeedItem>();
        foreach (var id in inScope)
        {
            var user = usersById[id];
            items[id] = new DirectoryFeedItem(
                DirectoryFeedTypes.User, id, Username: user.SamAccountName, DisplayName: Blank(user.DisplayName), Email: Blank(user.Mail),
                Enabled: user.Enabled, Locked: user.Locked, Kind: kindOf?.Invoke(user));
        }

        // The groups the app's filter lists (by name or DN, as the groups claim finds them), then every group nested in them, which
        // is sent for its structure only, without a name.
        var listed = new HashSet<Guid>();
        foreach (var name in scope.GroupFilter)
        {
            // Never left out: a renamed group would read to the app as a removed one.
            listed.Add(Resolve(groupsById.Values, name).Id);
        }

        var included = new Dictionary<Guid, bool>();
        var pending = new Stack<Guid>(listed);
        while (pending.Count > 0)
        {
            var id = pending.Pop();
            if (included.ContainsKey(id) || !groupsById.TryGetValue(id, out var group))
            {
                continue;
            }

            included[id] = listed.Contains(id);
            foreach (var member in group.MemberIds.Where(groupsById.ContainsKey))
            {
                pending.Push(member);
            }
        }

        foreach (var (id, isListed) in included)
        {
            var group = groupsById[id];
            items[id] = new DirectoryFeedItem(
                DirectoryFeedTypes.Group, id, Name: isListed ? group.Name : null,
                Members: [.. group.MemberIds.Distinct().Where(inScope.Contains).Order()],
                MemberGroups: [.. group.MemberIds.Distinct().Where(groupsById.ContainsKey).Order()],
                Hidden: isListed ? null : true);
        }

        return new Result(items, usersById.Keys.ToHashSet(), groupsById.Keys.ToHashSet());
    }

    // The domain's SID with the well-known RID 500 (Administrator) or 501 (Guest), the same in Active Directory and Samba.
    private static bool IsBuiltIn(string sid) => sid.Split('-') is ["S", "1", "5", "21", _, _, _, "500" or "501"];

    // The people who are members, nested groups counting, of any allowed group. An allowed group that can't be found is
    // never "nobody": the sign-in treats unknown membership as unknown, and so does the feed.
    private static HashSet<Guid> PeopleOf(IReadOnlyList<string> allowed, Dictionary<Guid, FeedSourceUser> usersById, Dictionary<Guid, FeedSourceGroup> groupsById)
    {
        var people = new HashSet<Guid>();
        var seen = new HashSet<Guid>();
        var pending = new Stack<FeedSourceGroup>();
        foreach (var name in allowed)
        {
            pending.Push(Resolve(groupsById.Values, name));
        }

        while (pending.Count > 0)
        {
            var group = pending.Pop();
            if (!seen.Add(group.Id))
            {
                continue;
            }

            foreach (var member in group.MemberIds)
            {
                if (usersById.ContainsKey(member))
                {
                    people.Add(member);
                }
                else if (groupsById.TryGetValue(member, out var nested))
                {
                    pending.Push(nested);
                }
            }
        }

        return people;
    }

    // AD never lists a primary group (normally Domain Users) in member, but it's membership like any other: the sign-in counts
    // it. A primary group that wasn't read would leave someone out of a list that looks whole, so there's no answer then.
    private static Dictionary<Guid, FeedSourceGroup> WithPrimaryMembers(IEnumerable<FeedSourceUser> users, IReadOnlyList<FeedSourceGroup> groups)
    {
        var distinct = groups.GroupBy(group => group.Id).Select(group => group.First()).ToList();
        var bySid = distinct.ToDictionary(group => group.Sid, group => new List<Guid>(), StringComparer.OrdinalIgnoreCase);
        foreach (var user in users)
        {
            if (!bySid.TryGetValue(user.PrimaryGroupSid, out var members))
            {
                throw new DirectoryFeedUnreadableException("An account's primary group wasn't found.");
            }

            members.Add(user.Id);
        }

        return distinct.ToDictionary(group => group.Id, group => bySid[group.Sid] is { Count: > 0 } primary
            ? group with { MemberIds = [.. group.MemberIds, .. primary] }
            : group);
    }

    // By name (sAMAccountName) or by distinguished name, like the groups claim, ignoring ASCII case only.
    private static FeedSourceGroup Resolve(IEnumerable<FeedSourceGroup> groups, string name)
    {
        var matches = groups.Where(group =>
            string.Equals(group.Name, name, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(group.DistinguishedName, name, StringComparison.OrdinalIgnoreCase)).Take(2).ToList();
        return matches.Count == 1 ? matches[0] : throw new DirectoryFeedGroupUnresolvedException(name);
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
