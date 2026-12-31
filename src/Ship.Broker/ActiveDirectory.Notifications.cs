using System.DirectoryServices.Protocols;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Notifications;

namespace Ship.Broker;

// Notifications. Both calls run as the broker: reminders run with nobody signed in, and a notice goes to an account's owner
// whoever changed it. They only read names, addresses and password dates; Ship.Broker.Core decides who gets what.
internal sealed partial class ActiveDirectory : INotificationDirectory
{
    private const int SmartcardRequired = 0x40000;
    private const int NotificationPageSize = 500;

    // Enabled users whose password can expire and who don't need a smart card. Ship.Broker.Core checks each one again.
    private const string ExpiryFilter =
        "(&(objectCategory=person)(objectClass=user)(pwdLastSet>=1)" +
        "(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(userAccountControl:1.2.840.113556.1.4.803:=65536))(!(userAccountControl:1.2.840.113556.1.4.803:=262144)))";

    // Built on first use: static initializers in different partial files run in no guaranteed order.
    private static string[] ExpiryAttributes => field ??= [.. AccountAttributes, "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed", "otherMailbox", "mail"];

    private static string[] ContactAttributes => field ??= [.. AccountAttributes, "otherMailbox", "mail"];

    public Task<ExpiryScan> FindPasswordExpiriesAsync(ExpirySearch search, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            var found = new List<ExpiryCandidate>();
            var scanned = 0;
            foreach (var ou in search.Ous)
            {
                var request = new SearchRequest(ou, ExpiryFilter, SearchScope.Subtree, ExpiryAttributes);
                var paging = new PageResultRequestControl(NotificationPageSize);
                request.Controls.Add(paging);
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var response = (SearchResponse)connection.SendRequest(request);
                    foreach (SearchResultEntry entry in response.Entries)
                    {
                        if (++scanned > search.MaxScanned)
                        {
                            return new ExpiryScan(found, search.MaxScanned, Truncated: true);
                        }

                        if (ToExpiryCandidate(connection, entry, search) is { } candidate)
                        {
                            found.Add(candidate);
                        }
                    }

                    if (response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie is not { Length: > 0 } cookie)
                    {
                        break;
                    }

                    paging.Cookie = cookie;
                }
            }

            return new ExpiryScan(found, scanned, Truncated: false);
        }), cancellationToken);

    public Task<IReadOnlyList<LockedAccount>> FindLockedOutAsync(DateTimeOffset since, int max, CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyList<LockedAccount>>(() => AsBroker(connection =>
        {
            var request = new SearchRequest(_baseDn.Value,
                $"(&(objectCategory=person)(objectClass=user)(lockoutTime>={since.UtcDateTime.ToFileTimeUtc()}))",
                SearchScope.Subtree, [.. AccountAttributes, "lockoutTime"]);
            var paging = new PageResultRequestControl(NotificationPageSize);
            request.Controls.Add(paging);
            var found = new List<LockedAccount>();
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    if (found.Count < max && FileTime(Text(entry, "lockoutTime")) is { } at)
                    {
                        var account = ToAccount(entry);
                        found.Add(new LockedAccount(account.Sid, account.SamAccountName, at));
                    }
                }

                if (found.Count >= max || response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie is not { Length: > 0 } cookie)
                {
                    return found;
                }

                paging.Cookie = cookie;
            }
        }), cancellationToken);

    public Task<IReadOnlyList<GroupMember>?> FindGroupMembersAsync(string groupSid, int max, CancellationToken cancellationToken) =>
        Task.Run(() => NormalizeSid(groupSid) is { } sid
            ? AsBroker<IReadOnlyList<GroupMember>?>(connection =>
            {
                SearchResponse group;
                try
                {
                    group = (SearchResponse)connection.SendRequest(new SearchRequest($"<SID={sid}>", "(objectClass=group)", SearchScope.Base, "distinguishedName"));
                }
                catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
                {
                    return null;
                }

                if (group.Entries.Count != 1)
                {
                    return null;
                }

                // Primary group members aren't in the group's member list. Built-in groups (S-1-5-32) can't be one.
                var filter = $"(memberOf:1.2.840.113556.1.4.1941:={LdapFilter.Escape((string)group.Entries[0].Attributes["distinguishedName"][0])})";
                if (!sid.StartsWith("S-1-5-32-", StringComparison.Ordinal))
                {
                    filter = $"(|{filter}(primaryGroupID={sid[(sid.LastIndexOf('-') + 1)..]}))";
                }

                var request = new SearchRequest(_baseDn.Value, $"(&(!(objectClass=group)){filter})", SearchScope.Subtree, "objectSid", "sAMAccountName");
                var paging = new PageResultRequestControl(NotificationPageSize);
                request.Controls.Add(paging);
                var found = new List<GroupMember>();
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var response = (SearchResponse)connection.SendRequest(request);
                    foreach (SearchResultEntry entry in response.Entries)
                    {
                        if (found.Count < max)
                        {
                            var member = Bytes(entry, "objectSid") is { } bytes ? new SecurityIdentifier(bytes, 0).Value : "dn:" + entry.DistinguishedName;
                            found.Add(new GroupMember(member, Text(entry, "sAMAccountName") ?? entry.DistinguishedName));
                        }
                    }

                    if (found.Count >= max || response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie is not { Length: > 0 } cookie)
                    {
                        return found;
                    }

                    paging.Cookie = cookie;
                }
            })
            : null, cancellationToken);

    public Task<string?> FindDomainSidAsync(CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(_baseDn.Value, "(objectClass=*)", SearchScope.Base, "objectSid"));
            return response.Entries.Count == 1 && Bytes(response.Entries[0], "objectSid") is { } bytes ? new SecurityIdentifier(bytes, 0).Value : null;
        }), cancellationToken);

    public Task<NotificationContact?> FindContactAsync(string sid, CancellationToken cancellationToken) =>
        Task.Run(() => NormalizeSid(sid) is { } normalized
            ? AsBroker(connection => FindUserBySid(connection, normalized, ContactAttributes) is { } entry
                ? new NotificationContact(ToAccount(entry), RecoveryEmailOf(entry), Text(entry, "mail")?.Trim())
                : null)
            : null, cancellationToken);

    /// <summary>The entry as a candidate, or null when its password doesn't expire before <see cref="ExpirySearch.Until"/>.</summary>
    private ExpiryCandidate? ToExpiryCandidate(LdapConnection connection, SearchResultEntry entry, ExpirySearch search)
    {
        var (mustChange, neverExpires) = PasswordState(entry);
        var expires = neverExpires ? null : FileTime(Text(entry, "msDS-UserPasswordExpiryTimeComputed"));
        if (expires is null || expires > search.Until)
        {
            return null;
        }

        // A userAccountControl that can't be read counts as needing a smart card: no reminder for an account in an unknown state.
        var smartcard = UserAccountControl(entry) is not { } flags || (flags & SmartcardRequired) != 0;
        return new ExpiryCandidate(
            ToAccount(entry),
            FileTime(Text(entry, "pwdLastSet")),
            expires,
            neverExpires,
            mustChange,
            smartcard,
            RecoveryEmailOf(entry),
            Text(entry, "mail")?.Trim(),
            search.WithGroups ? TokenGroups(connection, entry.DistinguishedName) : null);
    }

    private static string? RecoveryEmailOf(SearchResultEntry entry) =>
        Texts(entry, "otherMailbox").FirstOrDefault(address => address.Contains('@', StringComparison.Ordinal))?.Trim();
}
