using Ship.Broker.Core;

namespace Ship.Tests.Broker;

internal sealed partial class FakeDirectory : IAppAccountDirectory
{
    public Task<string?> FindDnAsync(Guid id, CancellationToken cancellationToken) =>
        Task.FromResult(_objects.FirstOrDefault(item => item.Id == id)?.DistinguishedName);

    public Task<bool> AnyByNameAsync(CancellationToken cancellationToken) => Task.FromResult(_objects.Any(item =>
        string.Equals(item.DistinguishedName, $"OU={AppAccounts.OuName},{DomainDn}", StringComparison.OrdinalIgnoreCase) ||
        item.DistinguishedName.StartsWith($"CN={AppAccounts.GroupName},", StringComparison.OrdinalIgnoreCase)));

    public void Delete(Guid id) => _objects.RemoveAll(item => item.Id == id);
}
