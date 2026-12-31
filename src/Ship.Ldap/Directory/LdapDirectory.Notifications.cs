using System.Globalization;
using Ship.Broker.Core.DirectoryText;
using Ship.Ldap.Filters;
using Ship.Broker.Core.Notifications;
using Ship.Ldap.Client;

namespace Ship.Ldap.Directory;

// Notifications, with the service account's rights (reminders run with nobody signed in, and a notice goes to an account's
// owner whoever changed it). Only reads: names, addresses and password dates; Ship.Broker.Core decides who gets what.
// Active Directory and Samba give the expiry with fine-grained policies counted (msDS-UserPasswordExpiryTimeComputed);
// OpenLDAP's comes from ppolicy (pwdChangedTime and the policy's pwdMaxAge), and an account whose expiry can't be told is left out.
internal sealed partial class LdapDirectory : INotificationDirectory
{
    private const int SmartcardRequired = 0x40000;

    private string[] ContactAttributes => [.. AccountAttributes, .. MapAll(["otherMailbox", "mail"])];

    private string[] ExpiryAttributes => [.. ContactAttributes, .. _ad ? ["pwdLastSet", "msDS-UserPasswordExpiryTimeComputed"] : Array.Empty<string>()];

    public Task<ExpiryScan> FindPasswordExpiriesAsync(ExpirySearch search, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var found = new List<ExpiryCandidate>();
            var scanned = 0;
            foreach (var ou in search.Ous)
            {
                // One more than is left, so a full scan can be told apart from one that stopped at the limit.
                var entries = await session.SearchAsync(ou, LdapScope.Subtree, UsersFilter, ExpiryAttributes, search.MaxScanned - scanned + 1, cancellationToken);
                foreach (var entry in entries)
                {
                    if (++scanned > search.MaxScanned)
                    {
                        return new ExpiryScan(found, search.MaxScanned, Truncated: true);
                    }

                    if (!IsServiceAccount(entry) && await ToExpiryCandidateAsync(session, entry, search, cancellationToken) is { } candidate)
                    {
                        found.Add(candidate);
                    }
                }
            }

            return new ExpiryScan(found, scanned, Truncated: false);
        }, cancellationToken);

    public Task<IReadOnlyList<LockedAccount>> FindLockedOutAsync(DateTimeOffset since, int max, CancellationToken cancellationToken) =>
        AsServiceAccount<IReadOnlyList<LockedAccount>>(async session =>
        {
            // A permanent lock (OpenLDAP's "disabled") is dated long ago, so it never counts.
            var locked = _ad
                ? $"(lockoutTime>={since.UtcDateTime.ToFileTimeUtc()})"
                : $"(pwdAccountLockedTime>={since.UtcDateTime.ToString("yyyyMMddHHmmss'Z'", CultureInfo.InvariantCulture)})";
            var attribute = _ad ? "lockoutTime" : "pwdAccountLockedTime";
            var found = new List<LockedAccount>();
            foreach (var entry in await session.SearchAsync(BaseDn, LdapScope.Subtree, $"(&{UsersFilter}{locked})", [.. AccountAttributes, attribute], max, cancellationToken))
            {
                if (!IsServiceAccount(entry) && (_ad ? FileTime(entry.Text(attribute)) : GeneralizedTime(entry.Text(attribute))) is { } at)
                {
                    var account = await ToSignInAccountAsync(session, entry, cancellationToken);
                    found.Add(new LockedAccount(account.Sid, account.SamAccountName, at));
                }
            }

            return found;
        }, cancellationToken);

    public Task<IReadOnlyList<GroupMember>?> FindGroupMembersAsync(string groupSid, int max, CancellationToken cancellationToken) =>
        AsServiceAccount<IReadOnlyList<GroupMember>?>(async session =>
        {
            // OpenLDAP has no privileged groups to watch in Active Directory's sense.
            if (!_ad || SidText.ToBytes(groupSid) is not { } bytes)
            {
                return null;
            }

            // The whole domain, not just the configured base: the built-in groups and many admins sit outside an OU base.
            var domain = await DomainDnAsync(session, cancellationToken);
            var group = await session.SearchAsync(domain, LdapScope.Subtree, $"(&(objectCategory=group)(objectSid={Escape(bytes)}))", ["objectSid"], 1, cancellationToken);
            if (group.Count != 1)
            {
                return null;
            }

            // Primary group members aren't in the group's member list. Built-in groups (S-1-5-32) can't be one.
            var filter = $"(memberOf:{OpenLdapFilter.InChainRule}:={LdapFilter.Escape(group[0].DistinguishedName)})";
            if (!groupSid.StartsWith("S-1-5-32-", StringComparison.Ordinal))
            {
                filter = $"(|{filter}(primaryGroupID={groupSid[(groupSid.LastIndexOf('-') + 1)..]}))";
            }

            var members = await session.SearchAsync(domain, LdapScope.Subtree, $"(&(!(objectClass=group)){filter})", ["objectSid", "sAMAccountName"], max, cancellationToken);
            return [.. members.Select(entry => new GroupMember(
                entry.Bytes("objectSid") is { Count: > 0 } ? ReadSid(entry) : "dn:" + entry.DistinguishedName, entry.Text("sAMAccountName") ?? entry.DistinguishedName))];
        }, cancellationToken);

    public Task<string?> FindDomainSidAsync(CancellationToken cancellationToken) =>
        AsServiceAccount<string?>(async session =>
        {
            if (!_ad)
            {
                return null;
            }

            var entry = await session.SearchAsync(await DomainDnAsync(session, cancellationToken), LdapScope.Base, "(objectClass=*)", ["objectSid"], 1, cancellationToken);
            return entry.Count == 1 && entry[0].Bytes("objectSid") is { Count: > 0 } ? ReadSid(entry[0]) : null;
        }, cancellationToken);

    private async Task<string> DomainDnAsync(ILdapSession session, CancellationToken cancellationToken)
    {
        var root = await session.SearchAsync(string.Empty, LdapScope.Base, "(objectClass=*)", ["defaultNamingContext"], 1, cancellationToken);
        return root.Count == 1 && root[0].Text("defaultNamingContext") is { Length: > 0 } domain ? domain : BaseDn;
    }

    public Task<NotificationContact?> FindContactAsync(string sid, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
            await FindUserBySidAsync(session, sid, ContactAttributes, cancellationToken) is { } entry && !IsServiceAccount(entry)
                ? new NotificationContact(await ToSignInAccountAsync(session, entry, cancellationToken), RecoveryEmailOf(entry), Text(entry, "mail")?.Trim())
                : null, cancellationToken);

    /// <summary>The entry as a candidate, or null when its password doesn't expire before <see cref="ExpirySearch.Until"/> (or that can't be told).</summary>
    private async Task<ExpiryCandidate?> ToExpiryCandidateAsync(ILdapSession session, LdapEntry entry, ExpirySearch search, CancellationToken cancellationToken)
    {
        var state = await PasswordStateAsync(session, entry, cancellationToken);
        if (state.ExpiryUnknown || state.NeverExpires || state.Expires is not { } expires || expires > search.Until)
        {
            return null;
        }

        // OpenLDAP has no smart card flag; in Active Directory, flags that can't be read count as needing one.
        var smartcard = _ad && (UserAccountControl(entry) is not { } flags || (flags & SmartcardRequired) != 0);
        var groups = search.WithGroups ? await GroupsOfAsync(session, entry, cancellationToken) : null;
        return new ExpiryCandidate(
            await ToSignInAccountAsync(session, entry, cancellationToken),
            state.LastSet,
            expires,
            state.NeverExpires,
            state.MustChange,
            smartcard,
            RecoveryEmailOf(entry),
            Text(entry, "mail")?.Trim(),
            groups is null ? null : [.. groups.Select(group => group.Sid)]);
    }

    private string? RecoveryEmailOf(LdapEntry entry) =>
        Texts(entry, "otherMailbox").FirstOrDefault(address => address.Contains('@', StringComparison.Ordinal))?.Trim();
}
