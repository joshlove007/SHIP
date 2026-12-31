using System.Globalization;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Entra;
using Ship.Ldap.Client;
using Ship.Ldap.Filters;

namespace Ship.Ldap.Directory;

// Sign in with Microsoft Entra ID. The token is checked in Ship.Broker.Core; this finds the account it names and reads what
// a logon would have checked (expiry, lockout, password state, groups), with the service account. OpenLDAP accounts have
// no SID, so only matching by user principal name (mail) can find them.
internal sealed partial class LdapDirectory : IEntraDirectory
{
    // Bits of msDS-User-Account-Control-Computed.
    private const int ComputedLockout = 0x10;
    private const int ComputedPasswordExpired = 0x800000;

    public Task<DirectoryAccount?> FindByUserPrincipalNameAsync(string userPrincipalName, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            // Only the principal name: a token's name must never match someone else's login name.
            var entries = await session.SearchAsync(BaseDn, LdapScope.Subtree, $"(&{UsersFilter}({PrincipalAttribute}={LdapFilter.Escape(userPrincipalName)}))", AccountAttributes, 2, cancellationToken);
            return entries.Count == 1 && !IsServiceAccount(entries[0]) ? await ToSignInAccountAsync(session, entries[0], cancellationToken) : null;
        }, cancellationToken);

    public Task<EntraAccountState?> GetAccountStateAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            string[] attributes = _ad
                ? [.. AccountAttributes, "accountExpires", "msDS-User-Account-Control-Computed", "pwdLastSet", "adminCount"]
                : [.. AccountAttributes, "pwdReset", "pwdChangedTime", "pwdStartTime", "pwdEndTime"];
            if (await FindUserBySidAsync(session, account.Sid, attributes, cancellationToken) is not { } entry)
            {
                return null;
            }

            var groups = await GroupsOfAsync(session, entry, cancellationToken);
            var adminCount = _ad ? AccountAttributeText.AdminCount(entry.Text("adminCount")) : 0;
            if (adminCount == 0 && await IsProtectedByPolicyAsync(session, groups, cancellationToken))
            {
                adminCount = 1;
            }

            if (_ad)
            {
                // No password is checked here, so whatever can't be read leaves the state unknown, which refuses the sign-in.
                if (AccountAttributeText.ComputedFlags(entry.Text("msDS-User-Account-Control-Computed")) is not { } computed ||
                    UserAccountControl(entry) is not { } flags ||
                    !AccountAttributeText.TryAccountExpires(entry.Text("accountExpires"), out var accountExpires) ||
                    !AccountAttributeText.IsReadablePwdLastSet(entry.Text("pwdLastSet")))
                {
                    LogEntraStateUnreadable(_logger, account.SamAccountName);
                    return null;
                }

                return new EntraAccountState(
                    accountExpires,
                    (computed & ComputedLockout) != 0,
                    (computed & ComputedPasswordExpired) != 0,
                    // As for password sign-in: "password never expires" wins over pwdLastSet = 0, as it does in Windows.
                    PasswordFlags.MustChange(entry.Text("pwdLastSet"), flags),
                    adminCount,
                    groups?.Select(group => group.Sid).ToList());
            }

            var state = await PasswordStateAsync(session, entry, cancellationToken);
            // ppolicy's account validity (OpenLDAP 2.5 and later): before pwdStartTime or after pwdEndTime the bind is refused,
            // so Microsoft sign-in is too. A time that can't be read is unknown.
            var start = entry.Text("pwdStartTime");
            var end = entry.Text("pwdEndTime");
            if ((start is not null && GeneralizedTime(start) is null) || (end is not null && GeneralizedTime(end) is null))
            {
                LogEntraStateUnreadable(_logger, account.SamAccountName);
                return null;
            }

            var validUntil = GeneralizedTime(start) > _time.GetUtcNow() ? DateTimeOffset.MinValue : GeneralizedTime(end);
            if (state.ExpiryUnknown)
            {
                // No password is checked here: with no password policy to read, an expired password couldn't be told.
                LogEntraStateUnreadable(_logger, account.SamAccountName);
                return null;
            }

            return new EntraAccountState(
                validUntil,
                IsLockedOut(entry),
                state.Expires is { } expires && expires <= _time.GetUtcNow(),
                state.MustChange,
                adminCount,
                groups?.Select(group => group.Sid).ToList());
        }, cancellationToken);

    // Like the admin console's check, but a missing group is reported as an EntraSignIn setting.
    Task<bool> IEntraDirectory.IsMemberOfGroupAsync(DirectoryAccount account, string group, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var member = await IsAccountInGroupAsync(session, account, group, cancellationToken);
            if (member is null)
            {
                LogEntraGroupMissing(_logger, group);
            }

            return member == true;
        }, cancellationToken);

    [LoggerMessage(EventId = 1108, Level = LogLevel.Warning, Message = "The account state of {Account} (lockout, expiry, password) can't all be read with the service account, so Sign in with Microsoft was refused.")]
    private static partial void LogEntraStateUnreadable(ILogger logger, string account);

    [LoggerMessage(EventId = 1106, Level = LogLevel.Warning, Message = "The group '{Group}' in EntraSignIn AllowedGroups wasn't found, so it lets nobody sign in.")]
    private static partial void LogEntraGroupMissing(ILogger logger, string group);
}
