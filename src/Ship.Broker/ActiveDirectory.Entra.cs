using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Entra;

namespace Ship.Broker;

// Sign in with Microsoft Entra ID. The token is checked in Ship.Broker.Core; all that's needed here is finding the account it
// names, reading what a Windows logon would have checked (expiry, lockout, password state, groups), and AllowedGroups
// membership. All of it runs as the broker, like the lookups for password sign-in.
internal sealed partial class ActiveDirectory : IEntraDirectory
{
    // Bits of msDS-User-Account-Control-Computed.
    private const int ComputedLockout = 0x10;
    private const int ComputedPasswordExpired = 0x800000;

    private static readonly string[] EntraStateAttributes =
        ["accountExpires", "msDS-User-Account-Control-Computed", "pwdLastSet", "userAccountControl", "msDS-UserPasswordExpiryTimeComputed", "adminCount"];

    public Task<DirectoryAccount?> FindByUserPrincipalNameAsync(string userPrincipalName, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            // Only userPrincipalName: a token's name must never match someone else's sAMAccountName.
            var filter = $"(&(objectCategory=person)(objectClass=user)(userPrincipalName={LdapFilter.Escape(userPrincipalName)}))";
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(_baseDn.Value, filter, SearchScope.Subtree, AccountAttributes));
            return response.Entries.Count == 1 ? ToAccount(response.Entries[0]) : null;
        }), cancellationToken);

    public Task<EntraAccountState?> GetAccountStateAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() => NormalizeSid(account.Sid) is { } sid
            ? AsBroker(connection =>
            {
                if (FindUserBySid(connection, sid, EntraStateAttributes) is not { } entry)
                {
                    return null;
                }

                // No password is checked for an Entra sign-in, so whatever can't be read leaves the state unknown, which refuses it.
                if (AccountAttributeText.ComputedFlags(Text(entry, "msDS-User-Account-Control-Computed")) is not { } computed ||
                    UserAccountControl(entry) is null ||
                    !AccountAttributeText.TryAccountExpires(Text(entry, "accountExpires"), out var expires) ||
                    !AccountAttributeText.IsReadablePwdLastSet(Text(entry, "pwdLastSet")))
                {
                    LogEntraStateUnreadable(_logger, account.SamAccountName);
                    return null;
                }

                return new EntraAccountState(
                    expires,
                    (computed & ComputedLockout) != 0,
                    (computed & ComputedPasswordExpired) != 0,
                    // As for password sign-in: "password never expires" wins over pwdLastSet = 0, as it does in Windows.
                    PasswordState(entry).MustChange,
                    AccountAttributeText.AdminCount(Text(entry, "adminCount")),
                    TokenGroups(connection, entry.DistinguishedName));
            })
            : null, cancellationToken);

    /// <summary>Every group the account is in, nested ones and the primary group included, or null when they can't be read.</summary>
    private static List<string>? TokenGroups(LdapConnection connection, string distinguishedName)
    {
        try
        {
            // tokenGroups is computed by the DC and can only be read with a base search on the user.
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(distinguishedName, "(objectClass=*)", SearchScope.Base, "tokenGroups"));
            return response.Entries.Count == 1 && response.Entries[0].Attributes.Contains("tokenGroups")
                ? [.. response.Entries[0].Attributes["tokenGroups"].GetValues(typeof(byte[])).Cast<byte[]>().Select(bytes => new SecurityIdentifier(bytes, 0).Value)]
                : null;
        }
        catch (Exception ex) when (ex is DirectoryOperationException or LdapException)
        {
            return null;
        }
    }

    // Like the admin console's check, but a missing group is reported as an EntraSignIn setting.
    Task<bool> IEntraDirectory.IsMemberOfGroupAsync(DirectoryAccount account, string group, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            if (FindGroupSid(group) is not { } groupSid)
            {
                LogEntraGroupMissing(_logger, group);
                return false;
            }

            using var identity = S4UIdentity(account);
            return identity.Groups?.Contains(groupSid) == true;
        }, cancellationToken);

    [LoggerMessage(EventId = 1108, Level = LogLevel.Warning, Message = "The account state of {Account} (lockout, expiry, password) can't all be read, so Sign in with Microsoft was refused.")]
    private static partial void LogEntraStateUnreadable(ILogger logger, string account);

    [LoggerMessage(EventId = 1106, Level = LogLevel.Warning, Message = "The group '{Group}' in EntraSignIn AllowedGroups wasn't found, so it lets nobody sign in.")]
    private static partial void LogEntraGroupMissing(ILogger logger, string group);
}