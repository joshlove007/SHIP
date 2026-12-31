using Ship.Broker.Core;

namespace Ship.Tests.Broker;

internal sealed partial class FakeDirectory : IAppAccountDirectory
{
    public Task<string?> FindDnAsync(Guid id, CancellationToken cancellationToken) =>
        Task.FromResult(_objects.FirstOrDefault(item => item.Id == id)?.DistinguishedName);

    public Task<Guid?> FindOuAsync(CancellationToken cancellationToken) => Task.FromResult(IdAt($"OU={AppAccounts.OuName},{DomainDn}"));

    public async Task<Guid?> FindGroupAsync(Guid ou, CancellationToken cancellationToken) =>
        await FindDnAsync(ou, cancellationToken) is { } dn ? IdAt($"CN={AppAccounts.GroupName},{dn}") : null;

    private Guid? IdAt(string dn) =>
        _objects.FirstOrDefault(item => string.Equals(item.DistinguishedName, dn, StringComparison.OrdinalIgnoreCase))?.Id;
}
