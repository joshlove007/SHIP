using Ship.Broker.Core.OneTimeCodes;
using Ship.Channel;
using System.Collections.Concurrent;
using System.Collections.Frozen;

namespace Ship.Broker.Core.Sessions;

/// <summary>
/// When each signed-in session last confirmed it's them in SHIP's dialog (a code from their authenticator app, a recovery
/// code, or their password), and which proof an "Every time" action has already used up. Kept by the broker, never by the
/// portal or in the ticket. In memory: after a restart people are asked again.
/// </summary>
public sealed class ConfirmationStore(TimeProvider timeProvider)
{
    /// <summary>
    /// The most sessions kept without a confirm. Past it, a session that hasn't confirmed gets nothing from "Every time" until
    /// it does: it's asked, and the confirm is kept.
    /// </summary>
    internal const int MaxSessions = 20_000;

    /// <summary>How often stale sessions are looked for, at most.</summary>
    internal static readonly TimeSpan PruneEvery = TimeSpan.FromMinutes(1);

    private readonly ConcurrentDictionary<(string Sid, string PortalSession), Entry> _sessions = new();
    private long _prunedAt = long.MinValue;

    internal int Count => _sessions.Count;

    public void Record(string sid, string portalSessionId)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        var now = timeProvider.GetUtcNow();
        Prune(now);
        // A confirm is always kept, even past the cap: it's the person's own act and stepping up is rate limited.
        var entry = _sessions.GetOrAdd((sid, portalSessionId ?? string.Empty), _ => new Entry { Touched = now });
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
    public ProofUse UseFor(string sid, string portalSessionId)
    {
        var now = timeProvider.GetUtcNow();
        Prune(now);
        var key = (sid, portalSessionId ?? string.Empty);
        if (!_sessions.TryGetValue(key, out var entry))
        {
            // Over the cap nothing new is stored, so a use can't be remembered: every proof counts as used already, and the
            // person is asked. Their confirm is then kept (Record), and from then on this session works as usual.
            entry = _sessions.Count >= MaxSessions ? new Entry { Touched = now, Spent = true } : _sessions.GetOrAdd(key, _ => new Entry { Touched = now });
        }

        lock (entry)
        {
            entry.Touched = now;
        }

        return new ProofUse(entry, timeProvider);
    }

    // What nobody has used for longer than a session lives can go. So can what nobody has used for five minutes when the
    // store is full: a used proof only matters while the proof itself is younger than that (SessionTicket.JustSignedIn), so
    // forgetting it then never lets it count again, it only means the next action asks.
    private void Prune(DateTimeOffset now)
    {
        var last = Interlocked.Read(ref _prunedAt);
        if ((last != long.MinValue && now.UtcTicks - last < PruneEvery.Ticks) || Interlocked.CompareExchange(ref _prunedAt, now.UtcTicks, last) != last)
        {
            return;
        }

        var idle = _sessions.Count >= MaxSessions ? SessionTicket.JustSignedIn : SessionTicketService.Lifetime;
        foreach (var stale in _sessions.Where(entry => now - entry.Value.Touched > idle).Select(entry => entry.Key).ToList())
        {
            _sessions.TryRemove(stale, out _);
        }
    }

    internal sealed class Entry
    {
        public DateTimeOffset Touched;
        public DateTimeOffset? Confirmed;
        public DateTimeOffset? UsedProof;
        public DateTimeOffset? SteppedUp;
        public DateTimeOffset UsedAt;
        public string? Flow;
        public bool Spent;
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
            if (_entry.Spent)
            {
                return DateTimeOffset.MinValue;
            }

            if (_entry.UsedProof != proof)
            {
                return null;
            }

            // A secret reveal is one request on its own, so a used proof is spent at once: the next reveal asks again.
            if (ConfirmFlow.Alone)
            {
                return _entry.UsedAt - TimeSpan.FromTicks(1);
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

    /// <summary>
    /// Whether <paramref name="proof"/> was already one change's new step-up (<see cref="TakeStepUp"/>). Other uses don't count:
    /// a request that checked the proof and then lost a conflict retries with it.
    /// </summary>
    public bool SteppedUp(DateTimeOffset proof)
    {
        lock (_entry)
        {
            // Proofs only move forward: one at or before the latest used up is never new again (tickets A, B, then A).
            return _entry.Spent || proof <= _entry.SteppedUp;
        }
    }

    /// <summary>
    /// Uses <paramref name="proof"/> as the new step-up of one change (Dock 1.6 §12.2: which portals may show SHIP, or
    /// asking less often), once: false when one already had it, so two changes racing can't share it.
    /// </summary>
    public bool TakeStepUp(DateTimeOffset proof)
    {
        lock (_entry)
        {
            if (_entry.Spent || proof <= _entry.SteppedUp)
            {
                return false;
            }

            _entry.SteppedUp = proof;
        }

        Use(proof);
        return true;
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
    private static readonly AsyncLocal<bool> Single = new();

    /// <summary>
    /// The operations that only read (a preview, a list, a search), so they never use a confirm up. An explicit list, never
    /// guessed from a name: an operation that isn't here uses up the proof it relies on. Nothing that shows a secret
    /// belongs here (a test checks).
    /// </summary>
    internal static readonly FrozenSet<string> ReadOnlyOperations = new[]
    {
        AdminHistoryOperations.Activity, AppAccountOperations.Get, AdminObjectOperations.Attributes, AdminQueryOperations.BulkPreview,
        AdminOperations.Capabilities, AdminCreateOperations.Options, AdminDelegationOperations.Options, AdminDelegationOperations.Preview,
        AdminImportExportOperations.Preview, AdminObjectOperations.Get, AdminObjectOperations.Search, AdminDelegationOperations.Permissions,
        AdminQueryOperations.Catalog, AdminQueryOperations.Get, AdminRegistrationOperations.List, AdminAccountOperations.Get,
        AdminOperations.GetUser, AdminOffboardOperations.Preview, AdminAccountOperations.GetOrganization, AdminOperations.SearchUsers,
        AppTileOperations.Mine, AuthenticatorOperations.Mine, DockOperations.Status, FamilyOperations.Capabilities, FamilyOperations.Mine,
        HelpdeskOperations.Capabilities, HelpdeskOperations.Get, HelpdeskOperations.Search, PeopleOperations.Get, PeopleOperations.Options,
        PeopleOperations.Search, ProfileOperations.GetOptions, PushChannelOperations.Mine, QuestionsOperations.Mine,
        RecoveryOperations.SetupStatus, SettingsOperations.SearchDirectory, SettingsOperations.Get, PwmImportOperations.Preview,
        SetupOperations.Status, PasskeyOperations.Mine, AdminLifecycleOperations.DeletePreview, RecycleBinOperations.RestorePreview,
        RecycleBinOperations.Search, RecycleBinOperations.Status, PasswordPolicyOperations.Get, PasswordPolicyOperations.List,
        AdminImportExportOperations.Options,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>The operations that show a secret in one request, so "Every time" gives them no grace.</summary>
    internal static readonly FrozenSet<string> SingleRequestOperations = new[]
    {
        AdminSecretOperations.RevealLaps, AdminSecretOperations.RevealBitLocker,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>The start of a bulk action's or an import's flow name.</summary>
    public const string Plan = "plan:";

    /// <summary>The multi-step flow this request is a part of, bound to what it changes; null for a single action.</summary>
    public static string? Current => Flow.Value;

    /// <summary>The request only reads (a preview, a list), so it doesn't use a confirm up.</summary>
    public static bool Reading => ReadOnly.Value;

    /// <summary>The request shows a secret on its own, so a proof it used counts for nothing more.</summary>
    public static bool Alone => Single.Value;

    /// <summary>
    /// Says which multi-step flow this request is a part of, so its later steps don't ask again. Called from an operation's
    /// own async method, so it ends with the request.
    /// </summary>
    public static void Join(string flow) => Flow.Value = flow;

    internal static void Begin(string operation)
    {
        Flow.Value = null;
        ReadOnly.Value = ReadOnlyOperations.Contains(operation);
        Single.Value = SingleRequestOperations.Contains(operation);
    }
}
