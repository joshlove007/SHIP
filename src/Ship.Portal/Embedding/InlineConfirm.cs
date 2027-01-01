using System.Security.Claims;
using MudBlazor;
using Ship.Portal.Broker;
using Ship.Portal.Components.Layout;
using Ship.Portal.Profile;

namespace Ship.Portal.Embedding;

/// <summary>What happened when SHIP tried to confirm it's them on the page.</summary>
internal enum InlineConfirmResult
{
    Confirmed,
    Cancelled,

    /// <summary>SHIP can't check anything here (a Microsoft sign-in): sign in again instead.</summary>
    Unavailable,
}

/// <summary>
/// "Confirm it's you" without leaving the page: a code from the person's authenticator app, or their password when they have
/// none. The broker checks it and records it for the session; nothing decided here unlocks anything. The same in a Dock host's
/// frame (since Dock 1.6, the frame follows SHIP's own setting), except that a password is only typed into the frame of a host
/// allowed SHIP's account and password pages.
/// </summary>
internal sealed class InlineConfirm(AuthenticatorClient authenticators, AdminClient admin, FrameHost host, TimeProvider time)
{
    // Long enough that one flow never asks twice while a page still holds the times it read before the confirm.
    private static readonly TimeSpan JustNow = TimeSpan.FromMinutes(1);

    private DateTimeOffset _confirmed = DateTimeOffset.MinValue;

    public bool JustConfirmed => time.GetUtcNow() - _confirmed < JustNow;

    private bool? _canAsk;

    /// <summary>Whether this session can confirm on the page, as far as it has been asked (<see cref="CanAskAsync"/>).</summary>
    public bool CanAsk => _canAsk == true;

    /// <summary>Whether this session can confirm on the page, so nothing needs a sign-in that would leave it.</summary>
    public async Task<bool> CanAskAsync(ClaimsPrincipal user, EmbedStart? embed)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (_canAsk is null && (await authenticators.GetMineAsync(user, CancellationToken.None)).Value is { } status)
        {
            _canAsk = status is { ConfirmHere: true, Unreadable: false };
        }

        return CanAsk;
    }

    /// <param name="refused">The broker just refused the change for want of a confirm, so ask even right after one.</param>
    public async Task<InlineConfirmResult> AskAsync(ClaimsPrincipal user, IDialogService dialogs, EmbedStart? embed, bool refused = false)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (JustConfirmed && !refused)
        {
            return InlineConfirmResult.Confirmed;
        }

        if (!await CanAskAsync(user, embed) ||
            (await authenticators.GetMineAsync(user, CancellationToken.None)).Value is not { ConfirmHere: true, Unreadable: false } status)
        {
            return InlineConfirmResult.Unavailable;
        }

        var proof = status is { Enabled: true, IsSet: true } ? StepUpProof.Code : StepUpProof.Password;
        if (embed?.Framed == true && proof == StepUpProof.Password && !host.AccountPages)
        {
            await FramedStepUp.NoPasswordsHereAsync(dialogs);
            return InlineConfirmResult.Cancelled;
        }

        var dialog = await dialogs.ShowAsync<Components.Common.StepUpDialog>("Confirm it's you",
            new DialogParameters<Components.Common.StepUpDialog> { { x => x.User, user }, { x => x.Proof, proof }, { x => x.Record, true } },
            new DialogOptions { MaxWidth = MaxWidth.ExtraSmall, FullWidth = true, CloseOnEscapeKey = true });
        if (await dialog.Result is not { Canceled: false })
        {
            return InlineConfirmResult.Cancelled;
        }

        _confirmed = time.GetUtcNow();
        // The times the console read before are out of date now.
        admin.Forget(user);
        return InlineConfirmResult.Confirmed;
    }
}
