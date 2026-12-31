using Ship.Broker.Core;

namespace Ship.Tests.Broker;

internal sealed partial class FakeDirectory : IAppAccountDirectory
{
    public Task<string?> FindDnAsync(Guid id, CancellationToken cancellationToken) =>
        Task.FromResult(_objects.FirstOrDefault(item => item.Id == id)?.DistinguishedName);

    public void Delete(Guid id) => _objects.RemoveAll(item => item.Id == id);
}
