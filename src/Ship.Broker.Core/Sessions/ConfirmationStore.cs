using Ship.Broker.Core.OneTimeCodes;
using System.Collections.Concurrent;

namespace Ship.Broker.Core.Sessions;

/// <summary>
/// When each signed-in session last confirmed it's them in SHIP's dialog (a code from their authenticator app, a recovery
/// code, or their password), and which proof an "Every time" action has already used up. Kept by the broker, never by the
/// portal or in the ticket. In memory: after a restart people are asked again.
/// </summary>
public sealed class ConfirmationStore(TimeProvider timeProvider)
{
    private readonly ConcurrentDictionary<(string Sid, string PortalSession), Entry> _sessions = new();

    public void Record(string sid, string portalSessionId)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        var now = timeProvider.GetUtcNow();
        // Nothing outlives its session, so what's older than a session can go.
        foreach (var stale in _sessions.Where(entry => now - entry.Value.Touched > SessionTicketService.Lifetime).Select(entry => entry.Key).ToList())
        {
            _sessions.TryRemove(stale, out _);
        }

        var entry = For(sid, portalSessionId);
        lock (entry)
        {
            entry.Confirmed = now;
            entry.Touched = now;
        }
    }

    /// <summary>When this session last confirmed; null when it didn't, or did before <paramref name="issuedAt"/> (another sign-in).</summary>
    public DateTimeOffset? LastFor(string sid, string portalSessionId, DateTimeOffset issuedAt) =>
        _sessions.TryGetValue((sid, portalSessionId ?? string.Empty), out var entry) && entry.Confirmed is { } at && at >= issuedAt ? at : null;

    /// <summary>What "Every time" actions have used of this session's proofs.</summary>
    public ProofUse UseFor(string sid, string portalSessionId) => new(For(sid, portalSessionId), timeProvider);

    private Entry For(string sid, string portalSessionId) =>
        _sessions.GetOrAdd((sid, portalSessionId ?? string.Empty), _ => new Entry { Touched = timeProvider.GetUtcNow() });

    internal sealed class Entry
    {
        public DateTimeOffset Touched;
        public DateTimeOffset? Confirmed;
        public DateTimeOffset? UsedProof;
        public DateTimeOffset UsedAt;
        public string? Flow;
    }
}

/// <summary>
/// "Every time" means one confirm per action: the first sensitive request that relies on a proof uses it up. The same
/// proof then only counts for <see cref="Grace"/> (the requests that make up one save), or for the rest of the same bulk
/// action or import (<see cref="ConfirmFlow"/>), which asks once at its start.
/// </summary>
public sealed class ProofUse
{
    public static readonly TimeSpan Grace = TimeSpan.FromSeconds(60);

    /// <summary>The longest one bulk action or import may run on one confirm.</summary>
    public static readonly TimeSpan LongestFlow = TimeSpan.FromMinutes(30);

    private readonly ConfirmationStore.Entry _entry;
    private readonly TimeProvider _time;

    internal ProofUse(ConfirmationStore.Entry entry, TimeProvider time)
    {
        _entry = entry;
        _time = time;
    }

    /// <summary>Until when a used proof still counts for this request; null when it hasn't been used.</summary>
    public DateTimeOffset? Until(DateTimeOffset proof)
    {
        lock (_entry)
        {
            if (_entry.UsedProof != proof)
            {
                return null;
            }

            if (ConfirmFlow.Current is not { } flow || flow != _entry.Flow)
            {
                return _entry.UsedAt + Grace;
            }

            // A bulk action or import runs on; a step that waits for a code gets as long as the code lives.
            return _entry.UsedAt + (flow.StartsWith(ConfirmFlow.Plan, StringComparison.Ordinal) ? LongestFlow : OneTimeCodeService.Lifetime);
        }
    }

    /// <summary>The flow this request is a part of is complete: its name earns nothing from now on.</summary>
    public void Finish()
    {
        lock (_entry)
        {
            if (_entry.Flow is { } flow && flow == ConfirmFlow.Current)
            {
                _entry.Flow = string.Empty;
            }
        }
    }

    public void Use(DateTimeOffset proof)
    {
        lock (_entry)
        {
            if (_entry.UsedProof != proof)
            {
                _entry.UsedProof = proof;
                _entry.UsedAt = _time.GetUtcNow();
                _entry.Flow = null;
            }

            _entry.Flow ??= ConfirmFlow.Current;
        }
    }
}

/// <summary>What the request being handled is, as far as "Every time" cares.</summary>
public static class ConfirmFlow
{
    private static readonly AsyncLocal<string?> Flow = new();
    private static readonly AsyncLocal<bool> ReadOnly = new();

    /// <summary>The start of a bulk action's or an import's flow name.</summary>
    public const string Plan = "plan:";

    /// <summary>The multi-step flow this request is a part of, bound to what it changes; null for a single action.</summary>
    public static string? Current => Flow.Value;

    /// <summary>The request only reads (a preview, a list), so it doesn't use a confirm up.</summary>
    public static bool Reading => ReadOnly.Value;

    /// <summary>
    /// Says which multi-step flow this request is a part of, so its later steps don't ask again. Called from an operation's
    /// own async method, so it ends with the request.
    /// </summary>
    public static void Join(string flow) => Flow.Value = flow;

    internal static void Begin(string operation)
    {
        Flow.Value = null;
        ReadOnly.Value = operation.EndsWith("preview", StringComparison.OrdinalIgnoreCase) ||
            operation[(operation.LastIndexOf('.') + 1)..] is "mine" or "status" or "get" or "list" or "capabilities" or "options" or "search" or "catalog";
    }
}
