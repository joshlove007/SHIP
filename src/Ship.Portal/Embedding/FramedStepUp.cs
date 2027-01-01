using System.Security.Claims;
using MudBlazor;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Components.Layout;
using Ship.Portal.Profile;

namespace Ship.Portal.Embedding;

/// <summary>
/// Step-up inside a home portal's frame: before a sensitive change made there (a password reset for someone else, a change
/// that needs a recent sign-in, removing an authenticator, new recovery codes), a person with an authenticator app also
/// enters a current code from it, on top of the checks SHIP's own window makes. Before a dangerous change in a host where
/// everything works, everyone confirms: a code, or their password without an authenticator app
/// (<see cref="ConfirmDangerousAsync"/>). Where the browser can't say whether a
/// guarded button is really in sight (no IntersectionObserver v2), every guarded click asks first: a code, or the current
/// password for someone without an authenticator app (<see cref="ConfirmGuardedAsync"/>). Whether the page is framed comes
/// from how it was requested (Sec-Fetch-Dest, carried into the live page by the server), never from the browser later. A
/// confirmation counts for <see cref="Window"/> in every page of this session in the same host (<see cref="FramedConfirmations"/>),
/// except where a fresh one is asked for. Pages outside a frame
/// skip all of this.
/// <para>
/// The order matters: dialogs can stay open for as long as the person likes, so what the host is allowed
/// (<see cref="FramedGrant"/>) is checked after the last of them, and the caller sends the change next. A change the broker
/// makes is authorized by the broker as it arrives; a change the portal makes itself must use
/// <see cref="ConfirmPortalChangeAsync"/>, which asks the broker to authorize it after the dialogs too.
/// </para>
/// </summary>
internal sealed class FramedStepUp(AuthenticatorClient authenticators, BrokerClient broker, ClientAddress client, FrameHost host, TimeProvider time,
    FramedConfirmations confirmations)
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    /// <summary>How long a guarded click's confirmation also counts as the fresh one the change behind it asks for.</summary>
    public static readonly TimeSpan GuardedFresh = TimeSpan.FromSeconds(30);

    // For a host nobody has named yet (several origins may frame the page, no welcome yet): this page's own window, as before.
    private DateTimeOffset _until = DateTimeOffset.MinValue;
    private DateTimeOffset _guarded = DateTimeOffset.MinValue;

    /// <summary>
    /// True when the change may go ahead: not framed, no authenticator to ask for, or a code from it checked out (now, or
    /// within <see cref="Window"/> unless <paramref name="fresh"/>; a fresh one may be the code just given for the click
    /// that started this), and the host still has <paramref name="grant"/> afterwards. False when it was cancelled, can't be
    /// checked, or the host lost it: the caller stops, and the person was told why. For changes the broker authorizes.
    /// </summary>
    public async Task<bool> ConfirmAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs, FramedGrant grant, bool fresh = false)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (embed?.Framed != true)
        {
            return true;
        }

        return await StepUpAsync(user, dialogs, fresh) && await StillGrantedAsync(grant, dialogs);
    }

    private async Task<bool> StepUpAsync(ClaimsPrincipal user, IDialogService dialogs, bool fresh)
    {
        var now = time.GetUtcNow();
        if (fresh ? now - _guarded < GuardedFresh : now < Until(user) || SignedInWithMfa(user, now))
        {
            // A guarded click's confirmation is used up by the one change it started.
            _guarded = DateTimeOffset.MinValue;
            return true;
        }

        if (await ProofFor(user, dialogs) is not { } proof)
        {
            return false;
        }

        if (proof == StepUpProof.Password)
        {
            // No authenticator app: nothing more to ask for than SHIP's own window does.
            return true;
        }

        return await AskAsync(user, dialogs, proof, guarded: false);
    }

    /// <summary>
    /// For a guarded click where the browser can't prove the button was in sight: a code from the person's authenticator app,
    /// or their current password when they have none. True when it checked out.
    /// </summary>
    public async Task<bool> ConfirmGuardedAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (embed?.Framed != true)
        {
            return true;
        }

        if (await ProofFor(user, dialogs) is not { } proof)
        {
            return false;
        }

        return await AskForAsync(user, dialogs, proof, guarded: true);
    }

    /// <summary>
    /// Right before a dangerous change made in the frame of a host where everything works (trust settings, delegation, secrets,
    /// deleting, bulk changes, imports): the host still does everything, the person proves it's them again (a code from their
    /// authenticator app, or their current password when they have none), and the host is checked once more. A code or
    /// password given for the guarded click that started it counts. With <paramref name="fresh"/> false, one given within
    /// <see cref="Window"/> (or at sign-in) counts too. Always true outside a frame. For changes the broker authorizes.
    /// </summary>
    public async Task<bool> ConfirmDangerousAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs, bool fresh = true)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (embed?.Framed != true)
        {
            return true;
        }

        // Nothing is asked for when the host can't do it anyway.
        if (!host.FullApp)
        {
            return await RefuseAsync(dialogs);
        }

        var now = time.GetUtcNow();
        if (fresh ? now - _guarded < GuardedFresh : now < Until(user) || SignedInWithMfa(user, now))
        {
            _guarded = DateTimeOffset.MinValue;
        }
        else if (await ProofFor(user, dialogs) is not { } proof || !await AskForAsync(user, dialogs, proof, guarded: false))
        {
            return false;
        }

        return await StillGrantedAsync(FramedGrant.Everything, dialogs);
    }

    /// <summary>
    /// For a dangerous change the portal makes itself, so the broker doesn't check it (the look, unpairing the broker, turning
    /// direct LDAP off): <see cref="ConfirmDangerousAsync"/>, then <paramref name="authorize"/> (the broker says this is an
    /// admin with a recent sign-in now, and the person is told when it isn't), then the host once more. Every dialog comes
    /// before these checks; make the change next, with nothing awaited in between.
    /// </summary>
    public async Task<bool> ConfirmPortalChangeAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs, Func<Task<bool>> authorize)
    {
        ArgumentNullException.ThrowIfNull(authorize);
        return await ConfirmDangerousAsync(user, embed, dialogs) && await authorize() &&
               (embed?.Framed != true || await StillGrantedAsync(FramedGrant.Everything, dialogs));
    }

    private async Task<bool> StillGrantedAsync(FramedGrant grant, IDialogService dialogs) => await host.StillAsync(grant) || await RefuseAsync(dialogs);

    private static async Task<bool> RefuseAsync(IDialogService dialogs)
    {
        await dialogs.ShowMessageBoxAsync(
            "This portal can't do this any more",
            "Open SHIP in its own window to do this.",
            yesText: "OK");
        return false;
    }

    private async Task<bool> AskForAsync(ClaimsPrincipal user, IDialogService dialogs, StepUpProof proof, bool guarded)
    {
        // A password is only ever typed into the frame of a host allowed the account and password pages.
        if (proof == StepUpProof.Password && !host.AccountPages)
        {
            await dialogs.ShowMessageBoxAsync(
                "Confirm it's you",
                "This needs your password, and this portal doesn't take passwords for SHIP. Open SHIP in its own window to do this.",
                yesText: "OK");
            return false;
        }

        return await AskAsync(user, dialogs, proof, guarded);
    }

    // A second factor proven when signing in (the session's mfa_at) counts like a code given here, within the same window.
    private static bool SignedInWithMfa(ClaimsPrincipal user, DateTimeOffset now) =>
        ShipClaims.SignInFactsOf(user).MfaAt is { } mfaAt && mfaAt <= now && now - mfaAt < Window;

    // A code given in this host's frame within the window, on any of its pages for this session (SH-30).
    /// <summary>When a confirmation stops counting for <paramref name="user"/> in this page (for tests).</summary>
    internal DateTimeOffset UntilFor(ClaimsPrincipal user) => Until(user);

    /// <summary>A checked code: it counts in this page, and in the host's other pages when the session and host are known.</summary>
    internal void Record(ClaimsPrincipal user, DateTimeOffset now)
    {
        _until = now + Window;
        confirmations.Confirmed(user.FindFirstValue(ShipClaims.PortalSession), host.Origin, _until);
    }

    // Shared only under a known session and host; this page's own window always counts too.
    private DateTimeOffset Until(ClaimsPrincipal user)
    {
        var shared = confirmations.Until(user.FindFirstValue(ShipClaims.PortalSession), host.Origin);
        return shared > _until ? shared : _until;
    }

    /// <summary>Asks the broker whether the code or password is right for the person signed in.</summary>
    public Task<BrokerResult<AuthenticatorStepUpResult>> VerifyAsync(
        ClaimsPrincipal user, StepUpProof proof, string value, CancellationToken cancellationToken, bool record = false) =>
        broker.CallAsync<AuthenticatorStepUpResult>(
            AuthenticatorOperations.StepUp,
            proof == StepUpProof.Code
                ? new AuthenticatorStepUpRequest(ShipClaims.ToSessionRequest(user), Code: value, Record: record)
                : new AuthenticatorStepUpRequest(ShipClaims.ToSessionRequest(user), Password: value, Record: record),
            cancellationToken,
            clientAddress: client.Value);

    // A code when the person has an authenticator app, else the password (which only the guard asks for). Null, after
    // saying so, when that can't be found out.
    private async Task<StepUpProof?> ProofFor(ClaimsPrincipal user, IDialogService dialogs)
    {
        var mine = await authenticators.GetMineAsync(user, CancellationToken.None);
        if (mine.Value is not { } status || status.Unreadable)
        {
            // Not knowing whether there's one to ask for is never "there isn't".
            await dialogs.ShowMessageBoxAsync(
                "Confirm it's you",
                "SHIP couldn't check your authenticator app just now, so this can't be done here. Try again, or open SHIP in its own window.",
                yesText: "OK");
            return null;
        }

        return status is { Enabled: true, IsSet: true } ? StepUpProof.Code : StepUpProof.Password;
    }

    private async Task<bool> AskAsync(ClaimsPrincipal user, IDialogService dialogs, StepUpProof proof, bool guarded)
    {
        var dialog = await dialogs.ShowAsync<Components.Common.StepUpDialog>("Confirm it's you",
            new DialogParameters<Components.Common.StepUpDialog> { { x => x.User, user }, { x => x.Proof, proof } },
            new DialogOptions { MaxWidth = MaxWidth.ExtraSmall, FullWidth = true, CloseOnEscapeKey = true });
        if (await dialog.Result is not { Canceled: false })
        {
            return false;
        }

        var now = time.GetUtcNow();
        Record(user, now);
        if (guarded)
        {
            _guarded = now;
        }

        return true;
    }
}

/// <summary>What step-up asks the person for.</summary>
public enum StepUpProof
{
    Code,
    Password,
}
