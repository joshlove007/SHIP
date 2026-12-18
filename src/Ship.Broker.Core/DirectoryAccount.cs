using Ship.Channel;

namespace Ship.Broker.Core;

/// <summary>A directory account as the broker sees it before deciding anything.</summary>
public sealed record DirectoryAccount(
    string Sid,
    string SamAccountName,
    string UserPrincipalName,
    string DisplayName,
    string DistinguishedName,
    bool IsEnabled)
{
    public AccountSummary ToSummary() => new(Sid, SamAccountName, UserPrincipalName, DisplayName);
}
