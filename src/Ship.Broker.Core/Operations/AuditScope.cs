using System.Collections;
using Microsoft.Extensions.Logging;

namespace Ship.Broker.Core.Operations;

/// <summary>
/// Who a request comes from and which objects it's about, attached to every event logged while the broker handles it. The
/// router starts one per request as a logging scope, so the event log writes these as lines of their own before the message
/// (<c>Actor: ann</c>, <c>ActorSid: S-1-5-21-...</c>, <c>Targets: &lt;objectGUID&gt;, &lt;SID&gt;</c>), and the activity log and
/// each object's "SHIP activity" find events by them, whatever the message says. Features add to it where they resolve an
/// account or object: <see cref="SetActor"/> when a session or a proof names who acts, <see cref="AddTarget"/> when the
/// object an action is about has been read. Never secrets: names, SIDs and objectGUIDs only.
/// </summary>
public sealed class AuditScope : IEnumerable<KeyValuePair<string, object>>
{
    public const string OperationKey = "Operation";
    public const string ActorKey = "Actor";
    public const string ActorSidKey = "ActorSid";
    public const string TargetsKey = "Targets";

    /// <summary>The most objects one request names; bulk actions name each object in its own events anyway.</summary>
    public const int MaxTargets = 20;

    private const int MaxValueLength = 256;

    private static readonly AsyncLocal<AuditScope?> CurrentScope = new();

    private readonly Lock _lock = new();
    private readonly List<string> _targets = [];
    private string? _actor;
    private string? _actorSid;

    private AuditScope(string operation) => Operation = Clean(operation);

    public string Operation { get; }

    /// <summary>The scope of the request running now, if any.</summary>
    public static AuditScope? Current => CurrentScope.Value;

    /// <summary>Starts the scope of one request; events logged until it's disposed carry it.</summary>
    public static IDisposable? Begin(ILogger logger, string operation)
    {
        ArgumentNullException.ThrowIfNull(logger);
        var scope = new AuditScope(operation);
        CurrentScope.Value = scope;
        return logger.BeginScope(scope);
    }

    /// <summary>Who acts in the current request: the signed-in account, or the one a proof was checked for.</summary>
    public static void SetActor(DirectoryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        if (Current is { } scope)
        {
            lock (scope._lock)
            {
                scope._actor = Clean(account.SamAccountName);
                scope._actorSid = Clean(account.Sid);
            }
        }
    }

    /// <summary>An object the current request is about, by objectGUID and SID (either may be missing).</summary>
    public static void AddTarget(Guid? id, string? sid)
    {
        if (Current is not { } scope)
        {
            return;
        }

        lock (scope._lock)
        {
            foreach (var value in new[] { id is { } guid && guid != Guid.Empty ? guid.ToString("D") : null, string.IsNullOrWhiteSpace(sid) ? null : Clean(sid) })
            {
                if (value is not null && scope._targets.Count < MaxTargets && !scope._targets.Contains(value, StringComparer.OrdinalIgnoreCase))
                {
                    scope._targets.Add(value);
                }
            }
        }
    }

    /// <summary>
    /// For one object of many (a bulk action): objects added until it's disposed are dropped again then, so the next object's
    /// events don't name this one.
    /// </summary>
    public static IDisposable Item() => new ItemScope(Current);

    public IEnumerator<KeyValuePair<string, object>> GetEnumerator() => Snapshot().GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    public override string ToString() => string.Join("; ", Snapshot().Select(pair => $"{pair.Key}: {pair.Value}"));

    private List<KeyValuePair<string, object>> Snapshot()
    {
        lock (_lock)
        {
            var pairs = new List<KeyValuePair<string, object>>(4) { new(OperationKey, Operation) };
            if (_actor is not null)
            {
                pairs.Add(new(ActorKey, _actor));
            }

            if (_actorSid is not null)
            {
                pairs.Add(new(ActorSidKey, _actorSid));
            }

            if (_targets.Count > 0)
            {
                pairs.Add(new(TargetsKey, string.Join(", ", _targets)));
            }

            return pairs;
        }
    }

    // One line each in the event log: no line breaks or other control characters, and nothing unreasonably long.
    private static string Clean(string value)
    {
        var text = new string([.. value.Where(c => !char.IsControl(c))]).Trim();
        return text.Length <= MaxValueLength ? text : text[..MaxValueLength];
    }

    private sealed class ItemScope : IDisposable
    {
        private readonly AuditScope? _scope;
        private readonly int _count;

        public ItemScope(AuditScope? scope)
        {
            _scope = scope;
            if (scope is not null)
            {
                lock (scope._lock)
                {
                    _count = scope._targets.Count;
                }
            }
        }

        public void Dispose()
        {
            if (_scope is null)
            {
                return;
            }

            lock (_scope._lock)
            {
                if (_scope._targets.Count > _count)
                {
                    _scope._targets.RemoveRange(_count, _scope._targets.Count - _count);
                }
            }
        }
    }
}
