using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Principal;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryFeed;

namespace Ship.Broker;

// The directory feed's reads (docs/directory-feed.md), with the broker's rights: every person with their primary group, and
// every group with the members it lists. What the feed shows is decided in Ship.Broker.Core (DirectoryFeed), never here.
internal sealed partial class ActiveDirectory : IDirectoryFeedSource
{
    // A ranged answer (servicePrincipalName;range=0-1499, the plain name empty) counts as having values.
    private static bool HasValues(SearchResultEntry entry, string attribute) =>
        Core.DirectoryFeed.LdapAttributes.HasValues(
            entry.Attributes.AttributeNames.Cast<string>().Select(name => (name, entry.Attributes[name].Count)), attribute);

    private const int FeedPageSize = 500;

    public Task<IReadOnlyList<FeedSourceUser>> ReadUsersAsync(CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyList<FeedSourceUser>>(() => AsBroker(connection =>
        {
            var request = new SearchRequest(_baseDn.Value, AdminDirectoryText.AllUsersFilter, SearchScope.Subtree, [.. AdminSummaryAttributes, "primaryGroupID", "memberOf", "isCriticalSystemObject", "servicePrincipalName", "description"]);
            var paging = new PageResultRequestControl(FeedPageSize);
            request.Controls.Add(paging);
            // Read once for the whole list. A record that can't be read would make every account an app's, and the feed would tell
            // the app everyone was removed.
            var isApp = _appAccounts.ForOnePass(DnOf) ?? throw new DirectoryFeedUnreadableException("Which accounts are apps' couldn't be read.");

            var users = new List<FeedSourceUser>();
            while (true)
            {
                var response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    // An account whose state can't be read is never taken for enabled: the feed is refused instead.
                    if (UserAccountControl(entry) is not { } control)
                    {
                        throw new DirectoryFeedUnreadableException("An account's state couldn't be read.");
                    }

                    // The primary group is always one of the account's own domain: its SID is the domain's with that RID.
                    if (Bytes(entry, "objectSid") is not { } sid || new SecurityIdentifier(sid, 0).AccountDomainSid is not { } domain ||
                        !uint.TryParse(Text(entry, "primaryGroupID"), NumberStyles.None, CultureInfo.InvariantCulture, out var primaryGroup))
                    {
                        throw new DirectoryFeedUnreadableException("An account's primary group couldn't be read.");
                    }

                    // Not ToAdminSummary: that reads the app accounts' record again for each account.
                    if (Bytes(entry, "objectGUID") is not { Length: 16 } guid || Text(entry, "sAMAccountName") is not { Length: > 0 } sam)
                    {
                        throw new DirectoryFeedUnreadableException("An account couldn't be read.");
                    }

                    users.Add(new FeedSourceUser(new Guid(guid), sam, Text(entry, "displayName") ?? sam, Text(entry, "mail"), (control & AccountDisabled) == 0, IsLockedOut(entry),
                        $"{domain.Value}-{primaryGroup}", new SecurityIdentifier(sid, 0).Value, isApp(entry.DistinguishedName, Texts(entry, "memberOf")),
                        CriticalSystemObject: string.Equals(Text(entry, "isCriticalSystemObject"), "TRUE", StringComparison.OrdinalIgnoreCase),
                        ServicePrincipal: HasValues(entry, "servicePrincipalName"), Description: Text(entry, "description"),
                        UserPrincipalName: Text(entry, "userPrincipalName")));
                }

                if (users.Count > DirectoryFeedLimits.MaxUsers)
                {
                    throw new DirectoryFeedUnreadableException("There are more people than the feed reads.");
                }

                var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
                if (cookie is not { Length: > 0 })
                {
                    return users;
                }

                paging.Cookie = cookie;
            }
        }), cancellationToken);

    public Task<IReadOnlyList<FeedSourceGroup>> ReadGroupsAsync(CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyList<FeedSourceGroup>>(() => AsBroker(connection =>
        {
            // The extended DN control gives every member as <GUID=...>;<SID=...>;DN, so members are keyed by objectGUID.
            var request = new SearchRequest(_baseDn.Value, "(objectCategory=group)", SearchScope.Subtree, "objectGUID", "objectSid", "sAMAccountName", "member");
            request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
            var paging = new PageResultRequestControl(FeedPageSize);
            request.Controls.Add(paging);
            var groups = new List<FeedSourceGroup>();
            while (true)
            {
                var response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry found in response.Entries)
                {
                    var entry = ToAdminEntry(connection, found, DirectoryFeedLimits.MaxMembersPerGroup, followRanges: true);
                    // A member list that was cut short must never look complete.
                    if (entry.Attributes.TryGetValue("member", out var members) && members.Truncated)
                    {
                        throw new DirectoryFeedUnreadableException("A group has more members than the feed reads.");
                    }

                    if (Bytes(found, "objectGUID") is not { Length: 16 } guid || Text(found, "sAMAccountName") is not { Length: > 0 } name ||
                        Bytes(found, "objectSid") is not { } sid)
                    {
                        throw new DirectoryFeedUnreadableException("A group couldn't be read.");
                    }

                    var ids = new List<Guid>();
                    foreach (var member in entry.Texts("member"))
                    {
                        if (AdminObjectText.ParseLink(member).Id is not { } id)
                        {
                            throw new DirectoryFeedUnreadableException("A group member couldn't be read.");
                        }

                        ids.Add(id);
                    }

                    groups.Add(new FeedSourceGroup(new Guid(guid), name, ToDistinguishedName(found), ids, new SecurityIdentifier(sid, 0).Value));
                }

                if (groups.Count > DirectoryFeedLimits.MaxGroups)
                {
                    throw new DirectoryFeedUnreadableException("There are more groups than the feed reads.");
                }

                var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
                if (cookie is not { Length: > 0 })
                {
                    return groups;
                }

                paging.Cookie = cookie;
            }
        }), cancellationToken);

    // With the extended DN control the entry's name is <GUID=...>;<SID=...>;CN=..., and the plain DN is its last part.
    private static string ToDistinguishedName(SearchResultEntry entry) => AdminObjectText.ParseLink(entry.DistinguishedName).DistinguishedName;
}
