using System.Security.Claims;
using MudBlazor;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Components.Layout;
using Ship.Portal.Profile;

namespace Ship.Portal.Embedding;

/// <summary>
/// What a sensitive change made in a Dock host's frame needs beyond what it needs at the top level (Dock 1.6 §12.2). Since
/// Dock 1.6 that's no extra confirm: SHIP's own "Confirm it's you" setting decides there exactly as at the top level (the
/// broker refuses, and the page asks inline, <see cref="InlineConfirm"/>). What's left here:
/// <list type="bullet">
/// <item>the host is still allowed the change, read again after the last dialog (<see cref="ConfirmAsync"/>,
/// <see cref="ConfirmDangerousAsync"/>);</item>
/// <item>the visibility fallback: where the browser can't say whether a guarded button is really in sight (no
/// IntersectionObserver v2), every guarded click asks anew, whatever the setting, and an earlier confirm doesn't count
/// (<see cref="ConfirmGuardedAsync"/>). That's a clickjacking protection, not a time limit, and it records no confirm.</item>
/// </list>
/// The click guard itself runs in the page (click-guard.js) and is enforced on the server by <see cref="FrameGuard"/>. Whether
/// the page is framed comes from how it was requested (Sec-Fetch-Dest), never from the browser later. Pages outside a frame
/// skip all of this. A change the portal makes itself, which the broker doesn't authorize, uses
/// <see cref="ConfirmPortalChangeAsync"/>.
/// </summary>
internal sealed class FramedStepUp(AuthenticatorClient authenticators, BrokerClient broker, ClientAddress client, FrameHost host, FrameGuard guard,
    TimeProvider time, FramedConfirmations confirmations)
{
    /// <summary>How long a code given in a host's frame is on record for that host's pages (<see cref="FramedConfirmations"/>).</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    // For a host nobody has named yet (several origins may frame the page, no welcome yet): this page's own record.
    private DateTimeOffset _until = DateTimeOffset.MinValue;

    /// <summary>
    /// True when the change may go ahead: not framed, or the host still has <paramref name="grant"/>. False when the host lost
    /// it: the caller stops, and the person was told why. For changes the broker authorizes.
    /// </summary>
    /// <param name="fresh">Kept for callers; a frame asks exactly what the top level does now.</param>
    public async Task<bool> ConfirmAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs, FramedGrant grant, bool fresh = false)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (embed?.Framed != true)
        {
            return true;
        }

        // Checked again if "Confirm it's you" opens before the change goes (FrameGuard.StillAllowedAsync).
        guard.Require(grant);
        return await StillGrantedAsync(grant, dialogs);
    }

    /// <summary>
    /// For a guarded click where the browser can't prove the button was in sight: a code from the person's authenticator app,
    /// or their current password when they have none, every time. True when it checked out; the server then takes the click's
    /// guard pass (<see cref="FrameGuard.SteppedUp"/>).
    /// </summary>
    public async Task<bool> ConfirmGuardedAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (embed?.Framed != true)
        {
            return true;
        }

        if (await ProofFor(user, dialogs) is not { } proof || !await AskForAsync(user, dialogs, proof))
        {
            return false;
        }

        Record(user, time.GetUtcNow());
        guard.SteppedUp();
        return true;
    }

    /// <summary>When the last code given in this host's frame stops being on record for <paramref name="user"/> (for tests).</summary>
    internal DateTimeOffset UntilFor(ClaimsPrincipal user)
    {
        var shared = confirmations.Until(user.FindFirstValue(ShipClaims.PortalSession), host.Origin);
        return shared > _until ? shared : _until;
    }

    /// <summary>
    /// A checked code: on record in this page, and in the host's other pages when the session and host are known (SH-30). Since
    /// Dock 1.6 it spares nothing in a frame: the guard fallback asks every time (§12.2), and everything else follows SHIP's own
    /// setting, which the broker keeps per session across every page and card.
    /// </summary>
    internal void Record(ClaimsPrincipal user, DateTimeOffset now)
    {
        _until = now + Window;
        confirmations.Confirmed(user.FindFirstValue(ShipClaims.PortalSession), host.Origin, _until);
    }

    /// <summary>
    /// Right before a dangerous change made in the frame of a host where everything works (trust settings, delegation, secrets,
    /// deleting, bulk changes, imports): the host still does everything. Always true outside a frame. For changes the broker
    /// authorizes, which asks under SHIP's own setting.
    /// </summary>
    /// <param name="fresh">Kept for callers; a frame asks exactly what the top level does now.</param>
    public async Task<bool> ConfirmDangerousAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs, bool fresh = true)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (embed?.Framed != true)
        {
            return true;
        }

        guard.Require(FramedGrant.Everything);
        return host.FullApp ? await StillGrantedAsync(FramedGrant.Everything, dialogs) : await RefuseAsync(dialogs);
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

    private async Task<bool> AskForAsync(ClaimsPrincipal user, IDialogService dialogs, StepUpProof proof)
    {
        // A password is only ever typed into the frame of a host allowed the account and password pages.
        if (proof == StepUpProof.Password && !host.AccountPages)
        {
            await NoPasswordsHereAsync(dialogs);
            return false;
        }

        var dialog = await dialogs.ShowAsync<Components.Common.StepUpDialog>("Confirm it's you",
            new DialogParameters<Components.Common.StepUpDialog> { { x => x.User, user }, { x => x.Proof, proof } },
            new DialogOptions { MaxWidth = MaxWidth.ExtraSmall, FullWidth = true, CloseOnEscapeKey = true });
        return await dialog.Result is { Canceled: false };
    }

    /// <summary>For a host that doesn't take passwords for SHIP, where only a password would do.</summary>
    internal static Task NoPasswordsHereAsync(IDialogService dialogs) => dialogs.ShowMessageBoxAsync(
        "Confirm it's you",
        "This needs your password, and this portal doesn't take passwords for SHIP. Open SHIP in its own window to do this.",
        yesText: "OK");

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

    // A code when the person has an authenticator app, else the password. Null, after saying so, when that can't be found out.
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
}

/// <summary>What step-up asks the person for.</summary>
public enum StepUpProof
{
    Code,
    Password,
}
