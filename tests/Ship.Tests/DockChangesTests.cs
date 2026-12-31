using Microsoft.Extensions.Logging.Abstractions;
using Ship.Broker.Core.Operations;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Embedding;

namespace Ship.Tests;

/// <summary>What <see cref="DockChanges"/> passes on for <c>dock:changed</c> (Dock 1.5).</summary>
public class DockChangesTests
{
    private static readonly Guid Ann = new("11111111-0000-4000-8000-000000000001");

    private static List<(string Kind, Guid Id)> Report(bool noObjectGuid, Action<DockChanges> save)
    {
        var hub = new BrokerHub(TimeProvider.System, NullLogger<BrokerHub>.Instance);
        using var writes = new DirectoryWriteLock();
        hub.AttachLocal(new BrokerOperationRouter([], writes, TimeProvider.System, NullLogger<BrokerOperationRouter>.Instance),
            new BrokerHello(ChannelProtocol.Version, "1.0.0", "dc.example.test", "example.test", noObjectGuid));
        var changes = new DockChanges(hub);
        var seen = new List<(string, Guid)>();
        changes.Saved += (kind, id) => seen.Add((kind, id));
        save(changes);
        return seen;
    }

    [Fact]
    public void A_user_or_group_is_named_and_nothing_else_is()
    {
        var seen = Report(noObjectGuid: false, changes =>
        {
            changes.Object(AdminObjectKind.User, Ann);
            changes.Object(AdminObjectKind.Group, Ann);
            changes.Object(AdminObjectKind.Computer, Ann);
            changes.Object(AdminObjectKind.OrganizationalUnit, Ann);
            changes.User(Guid.Empty);
            changes.Own(null);
        });

        Assert.Equal([("user", Ann), ("group", Ann)], seen);
    }

    [Fact]
    public void A_directory_without_objectGUID_never_names_anyone() =>
        Assert.Empty(Report(noObjectGuid: true, changes => changes.User(Ann)));
}
