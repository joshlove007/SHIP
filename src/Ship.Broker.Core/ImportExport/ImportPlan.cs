using System.Security.Cryptography;
using System.Text;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// A previewed import waiting to be applied: whose it is, its options, the rows it would change that haven't been applied
/// yet, and the tally so far. Only one request applies it at a time, and whether it's open and its rows still waiting is
/// checked in the same step that lets a request start, so two requests can never both apply the same row. Passwords from
/// the file are never kept: only a hash with a key of this plan's own, which goes with it.
/// </summary>
internal sealed class ImportPlan
{
    private readonly Lock _gate = new();
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly Dictionary<int, ImportPlannedRow> _pending = [];
    private int _done;
    private int _noChange;
    private int _skipped;
    private int _failed;
    private bool _applying;
    private bool _closed;

    public ImportPlan(Guid id, string adminSid, string admin, ImportOptions options, IEnumerable<(ImportWork Work, AdminImportRow Row)> changes, int noChange, int skipped,
        DateTimeOffset created, DateTimeOffset expires)
    {
        ArgumentNullException.ThrowIfNull(changes);
        Id = id;
        AdminSid = adminSid;
        Admin = admin;
        Options = options;
        Created = created;
        Expires = expires;
        _noChange = noChange;
        _skipped = skipped;
        foreach (var (work, row) in changes)
        {
            _pending[row.Line] = new ImportPlannedRow(row with { Password = null }, work.Fingerprint, work.Target, row.Password is { } password ? Digest(password) : null);
        }
    }

    public enum Start
    {
        Started,
        Busy,
        NotPending,
        Closed,
    }

    public Guid Id { get; }

    public string AdminSid { get; }

    public string Admin { get; }

    public ImportOptions Options { get; }

    public DateTimeOffset Created { get; }

    public DateTimeOffset Expires { get; }

    public string Description => Options.Mode == AdminImportMode.CreateUsers ? "create users" : $"update objects matched by {ImportRows.MatchLabel(Options.Match)}";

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

    /// <summary>Starts applying <paramref name="lines"/> (none, to stop the plan): only while it's open, nobody else applies it, and every row still waits.</summary>
    public Start TryBeginApply(IReadOnlyCollection<int> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);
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

            if (lines.Any(line => !_pending.ContainsKey(line)))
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

    /// <summary>Closes the plan when nobody is applying it, in the same step that checks; false when it's being applied or already closed.</summary>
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

    /// <summary>Closes the plan; false when it was already closed.</summary>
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

    public ImportPlannedRow? Pending(int line)
    {
        lock (_gate)
        {
            return _pending.GetValueOrDefault(line);
        }
    }

    /// <summary>Whether <paramref name="password"/> is the one the preview checked for <paramref name="planned"/> (in constant time).</summary>
    public bool SamePassword(ImportPlannedRow planned, string? password)
    {
        ArgumentNullException.ThrowIfNull(planned);
        return planned.PasswordDigest is null
            ? password is null
            : password is not null && CryptographicOperations.FixedTimeEquals(planned.PasswordDigest, Digest(password));
    }

    public void Record(int line, AdminImportOutcomeState state)
    {
        lock (_gate)
        {
            if (!_pending.Remove(line))
            {
                return;
            }

            switch (state)
            {
                case AdminImportOutcomeState.Done or AdminImportOutcomeState.PartlyDone:
                    _done++;
                    break;
                case AdminImportOutcomeState.NoChange:
                    _noChange++;
                    break;
                case AdminImportOutcomeState.Skipped:
                    _skipped++;
                    break;
                default:
                    _failed++;
                    break;
            }
        }
    }

    public AdminImportSummary Summary()
    {
        lock (_gate)
        {
            return new AdminImportSummary(_done, _noChange, _skipped, _failed, _pending.Count);
        }
    }

    private byte[] Digest(string password)
    {
        var bytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return HMACSHA256.HashData(_key, bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
