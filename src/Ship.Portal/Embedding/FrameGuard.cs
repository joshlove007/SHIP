using Microsoft.AspNetCore.Components.Server.Circuits;

namespace Ship.Portal.Embedding;

/// <summary>
/// The server's half of the Dock click guard (Dock 1.6 §12.2, A26). The guard itself can only run in the page
/// (click-guard.js), so when it lets a click through it tells this circuit (<see cref="Passed"/>, through the live page's own
/// .NET bridge, never the host). In a frame, <see cref="Broker.BrokerClient"/> sends a sensitive operation
/// (<see cref="FramedOperations"/>) only with such a pass: each is used up by the one click it came with (the requests that
/// make up that one action share it), and a missing or old one means the change isn't sent. Whether the page is framed
/// comes from how it was requested (Sec-Fetch-Dest, <see cref="Components.Layout.EmbedStart"/>), never from the browser later.
/// </summary>
/// <param name="time">The clock.</param>
/// <param name="still">
/// Whether the host still has a grant, with the pairings read again (<see cref="FrameHost.StillAsync"/>); null where there's
/// no host to ask (tests of the pass alone).
/// </param>
internal sealed class FrameGuard(TimeProvider time, Func<FramedGrant, Task<bool>>? still = null) : CircuitHandler
{
    /// <summary>The error a page gets when a framed change came without the guard's pass.</summary>
    public const string Refused = "frame_guard_refused";

    public const string RefusedMessage = "Nothing was changed. Point at the button, or tab to it, for a moment, then click it again.";

    /// <summary>The error a page gets when the host lost what the change needs while "Confirm it's you" was open.</summary>
    public const string HostLost = "frame_host_lost";

    public const string HostLostMessage = "Nothing was changed: this portal can't do this any more. Open SHIP in its own window to do this.";

    /// <summary>
    /// How long a pass waits for the change it was given for. Long enough for a confirmation the click opens and the person
    /// reads (a message box has no guarded button of its own); a guarded button in that dialog gives a fresh pass anyway.
    /// </summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    /// <summary>How long a change waits for the pass, in case the page's report is still on its way.</summary>
    public static readonly TimeSpan Wait = TimeSpan.FromMilliseconds(500);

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
    public void Start(bool framed) => _framed ??= framed;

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
            return true;
        }

        if (TryTake())
        {
            return Bind(activity);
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

        return TryTake() && Bind(activity);
    }

    private bool Bind(Activity activity)
    {
        activity.PassAt = time.GetUtcNow();
        return activity.HasPass = true;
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
    /// (the dialog's own guarded Confirm renews it), and the host still has what the change needs.
    /// </summary>
    public async Task<bool> StillAllowedAsync()
    {
        if (Current.Value is not { } activity)
        {
            return false;
        }

        if (TryTake())
        {
            Bind(activity);
        }

        if (!activity.HasPass || time.GetUtcNow() - activity.PassAt > Lifetime)
        {
            return false;
        }

        return still is null || await still(activity.Grant);
    }

    private bool TryTake()
    {
        lock (_gate)
        {
            if (_pass is { } at && time.GetUtcNow() - at <= Lifetime)
            {
                _pass = null;
                return true;
            }

            return false;
        }
    }

    /// <summary>Makes calls made from here this circuit's, each inbound activity (a click, a call from the page) on its own.</summary>
    internal IDisposable Enter()
    {
        var (circuit, activity) = (Circuit.Value, Current.Value);
        Circuit.Value = this;
        Current.Value = new Activity();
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
        public FramedGrant Grant = FramedGrant.Framing;
    }

    private sealed class Leave(FrameGuard? circuit, Activity? activity) : IDisposable
    {
        public void Dispose() => (Circuit.Value, Current.Value) = (circuit, activity);
    }
}
