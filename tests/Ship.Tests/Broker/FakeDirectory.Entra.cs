using Ship.Broker.Core;
using Ship.Broker.Core.Entra;

namespace Ship.Tests.Broker;

// Sign in with Microsoft Entra ID: finding accounts by userPrincipalName. Group membership is shared with the admin console
// (IsMemberOfGroupAsync in FakeDirectory.Admin.cs).
internal sealed partial class FakeDirectory : IEntraDirectory
{
    public Task<DirectoryAccount?> FindByUserPrincipalNameAsync(string userPrincipalName, CancellationToken cancellationToken) =>
        Task.FromResult(_accounts.SingleOrDefault(account => string.Equals(account.UserPrincipalName, userPrincipalName, StringComparison.OrdinalIgnoreCase)));
}
