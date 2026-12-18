using Ship.Broker.Core;
using Ship.Broker.Core.Entra;

namespace Ship.Tests.Broker;

// Sign in with Microsoft Entra ID: finding accounts by userPrincipalName and what a logon would check. Group membership is
// shared with the admin console (IsMemberOfGroupAsync in FakeDirectory.Admin.cs).
internal sealed partial class FakeDirectory : IEntraDirectory
{
    /// <summary>An ordinary account: never expires, not locked out, password fine, only in Domain Users.</summary>
    public static readonly EntraAccountState OrdinaryState = new(null, false, false, false, 0, ["S-1-5-21-100-200-300-513"]);

    /// <summary>Account state by SID; accounts not listed get <see cref="OrdinaryState"/>.</summary>
    public Dictionary<string, EntraAccountState?> EntraStates { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task<DirectoryAccount?> FindByUserPrincipalNameAsync(string userPrincipalName, CancellationToken cancellationToken) =>
        Task.FromResult(_accounts.SingleOrDefault(account => string.Equals(account.UserPrincipalName, userPrincipalName, StringComparison.OrdinalIgnoreCase)));

    public Task<EntraAccountState?> GetAccountStateAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.FromResult(EntraStates.TryGetValue(account.Sid, out var state) ? state : OrdinaryState);
}