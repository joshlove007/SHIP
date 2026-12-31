using System.Text.Json;
using Ship.Broker.Core.Notifications;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The groups an offboarding removed, by the account's objectGUID, so they can be added back. Kept in SHIP's own state file
/// (<c>offboard.json</c>), not on the account: whoever can edit an account in the directory could otherwise choose which
/// groups the next admin adds it to. A file that can't be read throws, so groups are never removed without a record.
/// </summary>
public sealed class OffboardStore(IReminderStateStore state)
{
    private readonly object _gate = new();

    public IReadOnlyList<Guid> Read(Guid user)
    {
        lock (_gate)
        {
            return Load().TryGetValue(user, out var groups) ? groups : [];
        }
    }

    public void Write(Guid user, IReadOnlyCollection<Guid> groups)
    {
        ArgumentNullException.ThrowIfNull(groups);
        lock (_gate)
        {
            var all = Load();
            if (groups.Count == 0)
            {
                all.Remove(user);
            }
            else
            {
                all[user] = [.. groups.Distinct()];
            }

            state.Write(JsonSerializer.Serialize(all));
        }
    }

    private Dictionary<Guid, List<Guid>> Load() =>
        state.Read() is { Length: > 0 } text ? JsonSerializer.Deserialize<Dictionary<Guid, List<Guid>>>(text) ?? [] : [];
}
