using Ship.Channel;

namespace Ship.Broker.Core;

/// <summary>A directory account as the broker sees it before deciding anything.</summary>
/// <param name="ObjectGuid">
/// Its objectGUID (entryUUID in OpenLDAP) as read with the broker's own rights when the account was looked up, or null when
/// the lookup didn't say. The admin console tells the admin's own account apart by it (<see cref="Admin.AdminSession.AccountId"/>).
/// </param>
public sealed record DirectoryAccount(
    string Sid,
    string SamAccountName,
    string UserPrincipalName,
    string DisplayName,
    string DistinguishedName,
    bool IsEnabled,
    Guid? ObjectGuid = null)
{
    /// <summary>
    /// Whether the account's status (userAccountControl) couldn't be read, so <see cref="IsEnabled"/> is false as the stricter
    /// reading rather than because the account is disabled. Code that must tell "no" from "don't know" (an OpenID Connect
    /// renewal, where "no" ends every session) checks this.
    /// </summary>
    public bool StatusUnreadable { get; init; }

    /// <summary>
    /// Whether the directory reported the account as a member of the "SHIP App Readers" group (<see cref="AppAccounts"/>): a bind
    /// account for an LDAP app, which SHIP never signs in. False when the lookup didn't read its groups; where the account sits
    /// in the directory is checked as well.
    /// </summary>
    public bool IsAppAccount { get; init; }

    public AccountSummary ToSummary() => new(Sid, SamAccountName, UserPrincipalName, DisplayName);
}
