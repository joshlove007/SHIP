using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// A previewed bulk action waiting to be applied: whose it is, what it does, the objects it would change that haven't been
/// applied yet, and the tally so far (the preview's no-changes and skips included). Only one request applies it at a time,
/// and whether it's still open and its objects still waiting is checked in the same step that lets a request start, so two
/// requests can never both apply the same object.
/// </summary>
internal sealed class BulkPlan(Guid id, string adminSid, string admin, BulkRequest request, string description, IReadOnlyDictionary<Guid, string> changes,
    int noChange, int skipped, DateTimeOffset created, DateTimeOffset expires, IReadOnlyDictionary<Guid, string>? expected = null)
{
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, string> _pending = new(changes);
    private int _done;
    private int _noChange = noChange;
    private int _skipped = skipped;
    private int _failed;
    private bool _applying;
    private bool _closed;

    /// <summary>What <see cref="TryBeginApply"/> found.</summary>
    public enum Start
    {
        Started,
        Busy,
        NotPending,
        Closed,
    }

    public Guid Id => id;

    /// <summary>What the preview read for this object, for actions that replace a value; null otherwise.</summary>
    public string? Expected(Guid target) => expected?.GetValueOrDefault(target);

    public string AdminSid => adminSid;

    public string Admin => admin;

    public BulkRequest Request => request;

    public string Description => description;

    public DateTimeOffset Created => created;

    public DateTimeOffset Expires => expires;

    public bool IsApplying
    {
        get
        {
            lock (_gate)
            {
                return _applying;
            }
        }
    }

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

    /// <summary>
    /// Starts applying <paramref name="targets"/> (none, to stop the plan): only while the plan is open, no other request is
    /// applying it, and every target is still waiting. <see cref="EndApply"/> ends it.
    /// </summary>
    public Start TryBeginApply(IReadOnlyCollection<Guid> targets)
    {
        ArgumentNullException.ThrowIfNull(targets);
        lock (_gate)
        {
            if (_closed)
            {
                return Start.Closed;
            }

            if (_applying)
            {
                return Start.Busy;
            }

            if (targets.Any(target => !_pending.ContainsKey(target)))
            {
                return Start.NotPending;
            }

            _applying = true;
            return Start.Started;
        }
    }

    public void EndApply()
    {
        lock (_gate)
        {
            _applying = false;
        }
    }

    /// <summary>
    /// Closes the plan when nobody is applying it, in the same step that checks (for ending a plan that's replaced or
    /// expired, which must never close one mid-apply); false when it's being applied or already closed.
    /// </summary>
    public bool TryCloseIfIdle()
    {
        lock (_gate)
        {
            if (_closed || _applying)
            {
                return false;
            }

            _closed = true;
            return true;
        }
    }

    /// <summary>Closes the plan, so nothing more is applied; false when it was already closed.</summary>
    public bool Close()
    {
        lock (_gate)
        {
            if (_closed)
            {
                return false;
            }

            _closed = true;
            return true;
        }
    }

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
