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
/// enters a current code from it, on top of the checks SHIP's own window makes. Whether the page is framed comes from how it
/// was requested (Sec-Fetch-Dest, carried into the live page by the server), never from the browser later. A code counts for
/// <see cref="Window"/> in this page, except where a fresh one is asked for. Pages outside a frame skip all of this.
/// </summary>
internal sealed class FramedStepUp(AuthenticatorClient authenticators, BrokerClient broker, ClientAddress client, TimeProvider time)
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    private DateTimeOffset _until = DateTimeOffset.MinValue;

    /// <summary>
    /// True when the change may go ahead: not framed, no authenticator to ask for, or a code from it checked out (now, or
    /// within <see cref="Window"/> unless <paramref name="fresh"/>). False when it was cancelled or can't be checked: the
    /// caller stops, and the person was told why.
    /// </summary>
    public async Task<bool> ConfirmAsync(ClaimsPrincipal user, EmbedStart? embed, IDialogService dialogs, bool fresh = false)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(dialogs);
        if (embed?.Framed != true)
        {
            return true;
        }

        if (!fresh && time.GetUtcNow() < _until)
        {
            return true;
        }

        var mine = await authenticators.GetMineAsync(user, CancellationToken.None);
        if (mine.Value is not { } status || status.Unreadable)
        {
            // Not knowing whether there's one to ask for is never "there isn't".
            await dialogs.ShowMessageBoxAsync(
                "Confirm it's you",
                "SHIP couldn't check your authenticator app just now, so this can't be done here. Try again, or open SHIP in its own window.",
                yesText: "OK");
            return false;
        }

        if (!status.Enabled || !status.IsSet)
        {
            return true;
        }

        var dialog = await dialogs.ShowAsync<Components.Common.StepUpDialog>("Confirm it's you",
            new DialogParameters<Components.Common.StepUpDialog> { { x => x.User, user } },
            new DialogOptions { MaxWidth = MaxWidth.ExtraSmall, FullWidth = true, CloseOnEscapeKey = true });
        if (await dialog.Result is not { Canceled: false })
        {
            return false;
        }

        if (!fresh)
        {
            _until = time.GetUtcNow() + Window;
        }

        return true;
    }

    /// <summary>Asks the broker whether <paramref name="code"/> is a current, unused code from the person's own app.</summary>
    public Task<BrokerResult<AuthenticatorStepUpResult>> VerifyAsync(ClaimsPrincipal user, string code, CancellationToken cancellationToken) =>
        broker.CallAsync<AuthenticatorStepUpResult>(
            AuthenticatorOperations.StepUp, new AuthenticatorConfirmRequest(ShipClaims.ToSessionRequest(user), code), cancellationToken, clientAddress: client.Value);
}
