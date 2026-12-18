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
    public AccountSummary ToSummary() => new(Sid, SamAccountName, UserPrincipalName, DisplayName);
}
