using System.Collections;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using Microsoft.Extensions.Logging;

namespace Ship.Broker.Core.Operations;

/// <summary>
/// Who a request comes from and which objects it's about, attached to every event logged while the broker handles it. The
/// router starts one per request as a logging scope, so the event log writes these as lines of their own before the message
/// (<c>Actor: ann</c>, <c>ActorSid: S-1-5-21-...</c>, <c>Targets: &lt;objectGUID&gt;, &lt;SID&gt;</c>), and the activity log and
/// each object's "SHIP activity" find events by them, whatever the message says. Features add to it where they resolve an
/// account or object: <see cref="SetActor"/> when a session or a proof names who acts, <see cref="AddTarget"/> when an object
/// the action is about has been read, <see cref="AddPrimaryTarget"/> for the one it's mainly about (an object just created),
/// and <see cref="Focus"/> or <see cref="Item"/> while working on one object of many. Never secrets: names, SIDs and
/// objectGUIDs only.
/// </summary>
public sealed class AuditScope : IEnumerable<KeyValuePair<string, object>>
{
    public const string OperationKey = "Operation";
    public const string ActorKey = "Actor";
    public const string ActorSidKey = "ActorSid";
    public const string TargetsKey = "Targets";

    /// <summary>
    /// The most objectGUIDs and SIDs one event names: room for a group change with its 100 members, while staying far below
    /// what one event log entry holds. Primary targets always fit; others beyond this are left out.
    /// </summary>
    public const int MaxTargets = 250;

    private const int MaxValueLength = 256;

    private static readonly AsyncLocal<AuditScope?> CurrentScope = new();


    [ThreadStatic]
    private static bool t_noting;

    private readonly Lock _lock = new();
    private List<string> _targets = [];
    private int _openItems;

    // The targets named when an exception was first thrown in this request inside an item or focus: those are dropped again
    // while it unwinds, before the router logs the failure (event 2006). Per request, so an exception object thrown again in
    // another request never brings this one's objects along; weak, so an exception nobody holds takes its entry with it.
    private ConditionalWeakTable<Exception, string[]>? _thrownWith;
    private string? _actor;
    private string? _actorSid;
    private string? _clientAddress;

    static AuditScope() => AppDomain.CurrentDomain.FirstChanceException += NoteThrown;

    private AuditScope(string operation) => Operation = Clean(operation);

    public string Operation { get; }

    /// <summary>
    /// The browser's address, when the portal vouched for one (<see cref="Ship.Channel.BrokerRequest.ClientAddress"/>, or the
    /// admin console's checked address). Only audit forwarding sends it on; it isn't one of the event log's lines.
    /// </summary>
    public string? ClientAddress
    {
        get
        {
            lock (_lock)
            {
                return _clientAddress;
            }
        }
    }

    /// <summary>The scope of the request running now, if any.</summary>
    public static AuditScope? Current => CurrentScope.Value;

    /// <summary>Starts the scope of one request; events logged until it's disposed carry it.</summary>
    /// <param name="clientAddress">The browser's address the request carries, already checked to be an IP address.</param>
    public static IDisposable? Begin(ILogger logger, string operation, string? clientAddress = null)
    {
        ArgumentNullException.ThrowIfNull(logger);
        var scope = new AuditScope(operation);
        scope._clientAddress = Address(clientAddress);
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

    /// <summary>
    /// Who acts, by name and SID as an earlier scope recorded them (<see cref="CurrentActor"/>): for work a request queued and
    /// the background does later, such as a security notice.
    /// </summary>
    public static void SetActor(string samAccountName, string sid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(samAccountName);
        ArgumentException.ThrowIfNullOrWhiteSpace(sid);
        if (Current is { } scope)
        {
            lock (scope._lock)
            {
                scope._actor = Clean(samAccountName);
                scope._actorSid = Clean(sid);
            }
        }
    }

    /// <summary>Who acts in the current request, as far as it's known yet: (null, null) without a scope or an actor.</summary>
    public static (string? Name, string? Sid) CurrentActor
    {
        get
        {
            if (Current is not { } scope)
            {
                return (null, null);
            }

            lock (scope._lock)
            {
                return (scope._actor, scope._actorSid);
            }
        }
    }

    /// <summary>The browser's address for the current request, once the portal vouched for it (ignored unless it's an IP address).</summary>
    public static void SetClientAddress(string? address)
    {
        if (Current is { } scope && Address(address) is { } checkedAddress)
        {
            lock (scope._lock)
            {
                scope._clientAddress = checkedAddress;
            }
        }
    }

    /// <summary>An object the current request is about, by objectGUID and SID (either may be missing).</summary>
    public static void AddTarget(Guid? id, string? sid)
    {
        if (Current is { } scope)
        {
            lock (scope._lock)
            {
                foreach (var value in Values(id, sid))
                {
                    if (scope._targets.Count < MaxTargets && !scope._targets.Contains(value, StringComparer.OrdinalIgnoreCase))
                    {
                        scope._targets.Add(value);
                    }
                }
            }
        }
    }

    /// <summary>
    /// The object the request is mainly about (for example the one it just created): named first, and never left out for the
    /// other objects it read on the way (members, groups, a manager).
    /// </summary>
    public static void AddPrimaryTarget(Guid? id, string? sid)
    {
        if (Current is { } scope)
        {
            lock (scope._lock)
            {
                var values = Values(id, sid).ToList();
                scope._targets.RemoveAll(value => values.Contains(value, StringComparer.OrdinalIgnoreCase));
                scope._targets.InsertRange(0, values);
                if (scope._targets.Count > MaxTargets)
                {
                    scope._targets.RemoveRange(MaxTargets, scope._targets.Count - MaxTargets);
                }
            }
        }
    }

    /// <summary>
    /// For one object of many (a bulk action): objects added until it's disposed are dropped again then, so the next object's
    /// events don't name this one. An exception thrown inside it still names them in the request's failure (event 2006).
    /// </summary>
    public static IDisposable Item() => new Restore(Current, focus: null);

    /// <summary>
    /// While working on some of the request's objects (one of many being moved, one group of several being changed): until
    /// it's disposed, events name only these, and whatever is read meanwhile; then the request's targets are back.
    /// </summary>
    public static IDisposable Focus(IEnumerable<(Guid? Id, string? Sid)> targets)
    {
        ArgumentNullException.ThrowIfNull(targets);
        return new Restore(Current, [.. targets.SelectMany(target => Values(target.Id, target.Sid)).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxTargets)]);
    }

    public IEnumerator<KeyValuePair<string, object>> GetEnumerator() => Snapshot().GetEnumerator();

    /// <summary>
    /// Names again the objects an item or focus named when <paramref name="exception"/> (or one it wraps) was thrown inside it:
    /// they were dropped as it unwound, so the failure's event would otherwise miss the object being worked on.
    /// </summary>
    public static void AddTargetsThrownWith(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        if (Current is not { } scope)
        {
            return;
        }

        lock (scope._lock)
        {
            for (var thrown = exception; thrown is not null && scope._thrownWith is { } noted; thrown = thrown.InnerException)
            {
                if (noted.TryGetValue(thrown, out var targets))
                {
                    scope._targets = [.. targets.Concat(scope._targets).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxTargets)];
                    return;
                }
            }
        }
    }

    // Raised on the throwing thread, in the request's async flow, before anything unwinds. Only the first throw of an exception
    // counts: an await throws it again further out, where the item is already gone.
    private static void NoteThrown(object? sender, FirstChanceExceptionEventArgs e)
    {
        if (t_noting || CurrentScope.Value is not { } scope)
        {
            return;
        }

        t_noting = true;
        try
        {
            lock (scope._lock)
            {
                if (scope._openItems > 0)
                {
                    (scope._thrownWith ??= []).TryAdd(e.Exception, [.. scope._targets]);
                }
            }
        }
#pragma warning disable CA1031 // An exception here would be raised again into this handler; losing the note only loses a target.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
        finally
        {
            t_noting = false;
        }
    }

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

    private static IEnumerable<string> Values(Guid? id, string? sid)
    {
        if (id is { } guid && guid != Guid.Empty)
        {
            yield return guid.ToString("D");
        }

        if (!string.IsNullOrWhiteSpace(sid))
        {
            yield return Clean(sid);
        }
    }

    private static string? Address(string? address) =>
        address is { Length: > 0 and <= Ship.Channel.BrokerRequest.MaxClientAddressLength } && System.Net.IPAddress.TryParse(address, out var parsed)
            ? parsed.ToString()
            : null;

    // One line each in the event log: no line breaks or other control characters, and nothing unreasonably long.
    private static string Clean(string value)
    {
        var text = new string([.. value.Where(c => !char.IsControl(c))]).Trim();
        return text.Length <= MaxValueLength ? text : text[..MaxValueLength];
    }

    /// <summary>Puts the request's targets back as they were when it was made.</summary>
    private sealed class Restore : IDisposable
    {
        private readonly AuditScope? _scope;
        private readonly List<string> _saved = [];
        private int _disposed;

        public Restore(AuditScope? scope, List<string>? focus)
        {
            _scope = scope;
            if (scope is null)
            {
                return;
            }

            lock (scope._lock)
            {
                _saved.AddRange(scope._targets);
                scope._openItems++;
                if (focus is not null)
                {
                    scope._targets = focus;
                }
            }
        }

        public void Dispose()
        {
            if (_scope is not null && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                lock (_scope._lock)
                {
                    _scope._targets = [.. _saved];
                    _scope._openItems--;
                }
            }
        }
    }
}
