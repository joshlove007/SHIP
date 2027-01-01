using Microsoft.AspNetCore.Components.Server.Circuits;

namespace Ship.Portal.Embedding;

/// <summary>
/// The server's half of the Dock click guard (Dock 1.6 §12.2, A26). The guard itself can only run in the page
/// (click-guard.js), so when it lets a click through it tells this circuit (<see cref="Passed"/>, through the live page's own
/// .NET bridge, never the host). In a frame, <see cref="Broker.BrokerClient"/> sends a sensitive operation
/// (<see cref="FramedOperations"/>) only with such a pass, bound to the one submit it was reported for (§12.2): the page
/// reports it synchronously just before that click's own event, the first change after it takes it within
/// <see cref="Claim"/>, and from then on it's that inbound activity's alone (the requests that make up that one action, and a
/// confirmation it awaits, share it). One nothing takes in time, or across a navigation, is dropped. Whether the page is framed
/// comes from how it was requested (Sec-Fetch-Dest, <see cref="Components.Layout.EmbedStart"/>), never from the browser later.
/// </summary>
/// <param name="time">The clock.</param>
/// <param name="still">
/// Whether the host still has a grant, with the pairings read again (<see cref="FrameHost.StillAsync"/>); null where there's
/// no host to ask (tests of the pass alone).
/// </param>
internal sealed class FrameGuard(
    TimeProvider time, Func<FramedGrant, Task<bool>>? still = null, Microsoft.AspNetCore.Components.NavigationManager? navigation = null) : CircuitHandler
{
    /// <summary>The error a page gets when a framed change came without the guard's pass.</summary>
    public const string Refused = "frame_guard_refused";

    public const string RefusedMessage = "Nothing was changed. Point at the button, or tab to it, for a moment, then click it again.";

    /// <summary>The error a page gets when the host lost what the change needs while "Confirm it's you" was open.</summary>
    public const string HostLost = "frame_host_lost";

    public const string HostLostMessage = "Nothing was changed: this portal can't do this any more. Open SHIP in its own window to do this.";

    /// <summary>
    /// How long a click's pass lasts once its change took it: long enough for a confirmation the click opens and awaits (a
    /// message box, "Confirm it's you"), counted from the click.
    /// </summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    /// <summary>How long a change waits for the pass, in case the page's report is still on its way.</summary>
    public static readonly TimeSpan Wait = TimeSpan.FromMilliseconds(500);

    /// <summary>How soon after the page's report the click's change has to take the pass: it's for that click only.</summary>
    public static readonly TimeSpan Claim = TimeSpan.FromSeconds(2);

    /// <summary>How long a step-up the guard asked for (a browser that can't prove the frame visible) counts for its pass.</summary>
    public static readonly TimeSpan SteppedUpFor = TimeSpan.FromSeconds(30);

    private static readonly AsyncLocal<FrameGuard?> Circuit = new();
    private static readonly AsyncLocal<Activity?> Current = new();

    private readonly object _gate = new();
    private bool? _framed;
    private DateTimeOffset? _pass;
    private DateTimeOffset? _steppedUp;
    private TaskCompletionSource? _arrived;

    /// <summary>The guard of the circuit a call comes from; null outside one (an endpoint, a background job).</summary>
    public static FrameGuard? Of => Circuit.Value;

    /// <summary>Set once, by the root component, from how the page was requested.</summary>
    public void Start(bool framed)
    {
        if (_framed is not null)
        {
            return;
        }

        _framed = framed;
        if (framed && navigation is not null)
        {
            // Said by the circuit's root component, so its navigation is set up by now. A pass nothing took was for a click
            // on the page being left.
            try
            {
                navigation.LocationChanged += (_, _) => Drop();
            }
            catch (InvalidOperationException)
            {
                // Not a page's circuit (a test's scope): no navigation to watch.
            }
        }
    }

    /// <summary>
    /// Framed, or not known yet. A circuit's root component says which before any click can arrive; until it has, a
    /// sensitive change is held to the frame's rules rather than let through.
    /// </summary>
    public bool Framed => _framed != false;

    /// <summary>
    /// The guard step-up for a browser that can't prove the frame is visible checked out (FramedStepUp), for the pass that
    /// follows it.
    /// </summary>
    public void SteppedUp()
    {
        lock (_gate)
        {
            _steppedUp = time.GetUtcNow();
        }
    }

    /// <summary>
    /// The page's click guard let a click through (click-guard.js). <paramref name="visible"/>: the browser proved the frame
    /// visible (IntersectionObserver v2). Otherwise the pass only counts right after a guard step-up, which the page asks
    /// for first; <paramref name="spared"/> marks the controls the guard spares that step-up (a form that proves who's there
    /// itself, the step-up's own button, a page nobody is signed in to).
    /// </summary>
    public void Passed(bool visible, bool spared)
    {
        lock (_gate)
        {
            var now = time.GetUtcNow();
            if (!visible && !spared)
            {
                // A new step-up for this submit: one counts once.
                if (_steppedUp is not { } at || now - at > SteppedUpFor)
                {
                    return;
                }

                _steppedUp = null;
            }

            _pass = now;
            _arrived?.TrySetResult();
            _arrived = null;
        }
    }

    /// <summary>
    /// For a run applied in chunks (a bulk action, an import): the first chunk needs the click's pass like any change, and
    /// the later chunks of that same plan, from the same click, go on the plan the broker bounds (30 minutes) rather than
    /// the pass's 2 minutes. A plan this click didn't start with a pass never goes.
    /// </summary>
    public async Task<bool> TakeForPlanAsync(Guid plan)
    {
        if (Current.Value is not { } activity)
        {
            return false;
        }

        if (activity.Plans.Contains(plan))
        {
            return true;
        }

        if (!await TakeAsync())
        {
            return false;
        }

        activity.Plans.Add(plan);
        return true;
    }

    /// <summary>
    /// Whether a sensitive change may be sent from this click: it already has its pass, or takes the one waiting (after
    /// <see cref="Wait"/> at most). The pass is the click's from then on, and nothing else can use it.
    /// </summary>
    public async Task<bool> TakeAsync()
    {
        if (Current.Value is not { } activity)
        {
            // Not from the page's own inbound activity (a click, a call from its script): nothing to tie a pass to.
            return false;
        }

        if (activity.HasPass)
        {
            return time.GetUtcNow() - activity.PassAt <= Lifetime;
        }

        if (TryTake(activity) is { } taken)
        {
            return Bind(activity, taken);
        }

        Task arrived;
        lock (_gate)
        {
            _arrived ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            arrived = _arrived.Task;
        }

        try
        {
            await arrived.WaitAsync(Wait, time);
        }
        catch (TimeoutException)
        {
            // No pass came: refused below.
        }

        return TryTake(activity) is { } late && Bind(activity, late);
    }

    private static bool Bind(Activity activity, DateTimeOffset at)
    {
        activity.PassAt = at;
        return activity.HasPass = true;
    }

    /// <summary>A navigation: a pass nothing has taken was for a click on the page being left, so it goes.</summary>
    public void Drop()
    {
        lock (_gate)
        {
            _pass = null;
        }
    }

    /// <summary>
    /// What this click's change needs of the host (<see cref="FramedStepUp"/> says, when it checks it): the strongest asked
    /// for, checked again by <see cref="StillAllowedAsync"/>. A change nothing said anything about needs the host to still
    /// frame SHIP at all.
    /// </summary>
    public void Require(FramedGrant grant)
    {
        if (Framed && Current.Value is { } activity && grant > activity.Grant)
        {
            activity.Grant = grant;
        }
    }

    /// <summary>
    /// Right before a change is sent again after "Confirm it's you" (the broker refused it for want of one, and the person
    /// confirmed in a dialog that may have stayed open a while): the click still has a pass no older than <see cref="Lifetime"/>
    /// (counted from the click), and the host still has what the change needs.
    /// </summary>
    public async Task<bool> StillAllowedAsync(Guid? plan = null)
    {
        if (Current.Value is not { } activity)
        {
            return false;
        }

        // Only this click's own pass: a later click's (the dialog's own Confirm) was that click's, not this one's. A chunk of
        // a plan this click started goes on the plan (TakeForPlanAsync).
        if (!activity.HasPass || (time.GetUtcNow() - activity.PassAt > Lifetime && !(plan is { } started && activity.Plans.Contains(started))))
        {
            return false;
        }

        return still is null || await still(activity.Grant);
    }

    // The pass waiting, if this activity may have it: within Claim of the report, or later (within Lifetime) when it was
    // already waiting as this activity came in, the click it was reported for, which may have awaited a message box first.
    // Either way only once: whoever takes it first has it.
    private DateTimeOffset? TryTake(Activity activity)
    {
        lock (_gate)
        {
            if (_pass is not { } at)
            {
                return null;
            }

            var age = time.GetUtcNow() - at;
            if (age <= Claim || (activity.Reserved == at && age <= Lifetime))
            {
                _pass = null;
                return at;
            }

            return null;
        }
    }

    /// <summary>Makes calls made from here this circuit's, each inbound activity (a click, a call from the page) on its own.</summary>
    internal IDisposable Enter()
    {
        var (circuit, activity) = (Circuit.Value, Current.Value);
        var entered = new Activity();
        lock (_gate)
        {
            // A pass reported just now is for this click (or the submit that follows it): it may still take it after a
            // message box it awaits, unless something else took it first.
            if (_pass is { } at && time.GetUtcNow() - at <= Claim)
            {
                entered.Reserved = at;
            }
        }

        Circuit.Value = this;
        Current.Value = entered;
        return new Leave(circuit, activity);
    }

    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(Func<CircuitInboundActivityContext, Task> next) =>
        async context =>
        {
            using (Enter())
            {
                await next(context);
            }
        };

    private sealed class Activity
    {
        public bool HasPass;
        public DateTimeOffset PassAt;
        public DateTimeOffset? Reserved;
        public readonly HashSet<Guid> Plans = [];
        public FramedGrant Grant = FramedGrant.Framing;
    }

    private sealed class Leave(FrameGuard? circuit, Activity? activity) : IDisposable
    {
        public void Dispose() => (Circuit.Value, Current.Value) = (circuit, activity);
    }
}
