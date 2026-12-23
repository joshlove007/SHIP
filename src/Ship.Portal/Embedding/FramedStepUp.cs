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
/// confirmation counts for <see cref="Window"/> in this page, except where a fresh one is asked for. Pages outside a frame
/// skip all of this.
/// </summary>
internal sealed class FramedStepUp(AuthenticatorClient authenticators, BrokerClient broker, ClientAddress client, FrameHost host, TimeProvider time)
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    /// <summary>How long a guarded click's confirmation also counts as the fresh one the change behind it asks for.</summary>
    public static readonly TimeSpan GuardedFresh = TimeSpan.FromSeconds(30);

    private DateTimeOffset _until = DateTimeOffset.MinValue;
    private DateTimeOffset _guarded = DateTimeOffset.MinValue;

    /// <summary>
    /// True when the change may go ahead: not framed, no authenticator to ask for, or a code from it checked out (now, or
    /// within <see cref="Window"/> unless <paramref name="fresh"/>; a fresh one may be the code just given for the click
    /// that started this). False when it was cancelled or can't be checked: the caller stops, and the person was told why.
    /// </summary>
    public async Task<bool> ConfirmAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs, bool fresh = false)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (embed?.Framed != true)
        {
            return true;
        }

        var now = time.GetUtcNow();
        if (fresh ? now - _guarded < GuardedFresh : now < _until || SignedInWithMfa(user, now))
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
    /// <see cref="Window"/> (or at sign-in) counts too. Always true outside a frame.
    /// </summary>
    public async Task<bool> ConfirmDangerousAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs, bool fresh = true)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (embed?.Framed != true)
        {
            return true;
        }

        if (!host.FullApp)
        {
            return await RefuseAsync(dialogs);
        }

        var now = time.GetUtcNow();
        if (fresh ? now - _guarded < GuardedFresh : now < _until || SignedInWithMfa(user, now))
        {
            _guarded = DateTimeOffset.MinValue;
            return true;
        }

        if (await ProofFor(user, dialogs) is not { } proof || !await AskForAsync(user, dialogs, proof, guarded: false))
        {
            return false;
        }

        return host.FullApp || await RefuseAsync(dialogs);
    }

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

    /// <summary>Asks the broker whether the code or password is right for the person signed in.</summary>
    public Task<BrokerResult<AuthenticatorStepUpResult>> VerifyAsync(ClaimsPrincipal user, StepUpProof proof, string value, CancellationToken cancellationToken) =>
        broker.CallAsync<AuthenticatorStepUpResult>(
            AuthenticatorOperations.StepUp,
            proof == StepUpProof.Code
                ? new AuthenticatorStepUpRequest(ShipClaims.ToSessionRequest(user), Code: value)
                : new AuthenticatorStepUpRequest(ShipClaims.ToSessionRequest(user), Password: value),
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
        _until = now + Window;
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
