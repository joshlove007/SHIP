using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// A previewed bulk action waiting to be applied: whose it is, what it does, the objects it would change that haven't been
/// applied yet, and the tally so far (the preview's no-changes and skips included). Only one request applies it at a time.
/// </summary>
internal sealed class BulkPlan(Guid id, string adminSid, string admin, BulkRequest request, string description, IReadOnlyDictionary<Guid, string> changes,
    int noChange, int skipped, DateTimeOffset created, DateTimeOffset expires)
{
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, string> _pending = new(changes);
    private int _done;
    private int _noChange = noChange;
    private int _skipped = skipped;
    private int _failed;
    private int _applying;

    public Guid Id => id;

    public string AdminSid => adminSid;

    public string Admin => admin;

    public BulkRequest Request => request;

    public string Description => description;

    public DateTimeOffset Created => created;

    public DateTimeOffset Expires => expires;

    public bool IsApplying => Volatile.Read(ref _applying) != 0;

    public int Remaining
    {
        get
        {
            lock (_gate)
            {
                return _pending.Count;
            }
        }
    }

    public bool TryBeginApply() => Interlocked.CompareExchange(ref _applying, 1, 0) == 0;

    public void EndApply() => Volatile.Write(ref _applying, 0);

    /// <summary>The name the preview showed, or null when the object isn't waiting in this plan.</summary>
    public string? Pending(Guid target)
    {
        lock (_gate)
        {
            return _pending.GetValueOrDefault(target);
        }
    }

    public void Record(Guid target, AdminBulkOutcomeState state)
    {
        lock (_gate)
        {
            if (!_pending.Remove(target))
            {
                return;
            }

            switch (state)
            {
                case AdminBulkOutcomeState.Done:
                    _done++;
                    break;
                case AdminBulkOutcomeState.NoChange:
                    _noChange++;
                    break;
                case AdminBulkOutcomeState.Skipped:
                    _skipped++;
                    break;
                default:
                    _failed++;
                    break;
            }
        }
    }

    public AdminBulkSummary Summary()
    {
        lock (_gate)
        {
            return new AdminBulkSummary(_done, _noChange, _skipped, _failed, _pending.Count);
        }
    }
}
