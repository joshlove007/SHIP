using System.Security.Claims;
using MudBlazor;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Components.Admin;

/// <summary>The quick actions on a user, from their page or a row of the Users list.</summary>
public enum AdminUserCommand
{
    Unlock,
    Enable,
    Disable,
}

/// <summary>The user actions a user's page and the Users list share, with the same checks and confirmations.</summary>
public abstract partial class AdminPageBase
{
    /// <summary>Asks for a recent sign-in when the account needs one, then confirms. True when the admin went ahead.</summary>
    private protected async Task<bool> ConfirmUserCommandAsync(AdminUserSummary user, AdminUserCommand command)
    {
        if (!await EnsureRecentSignInAsync(required: user.IsProtected))
        {
            return false;
        }

        var (title, message, yes) = UserCommandPrompt(user.DisplayName, command);
        return await Common.GuardedConfirmDialog.AskAsync(Dialogs, title, message, yes, "account") &&
               await ConfirmAgainAsync(stepUp: user.IsProtected);
    }

    private protected async Task<BrokerResult<AdminUserDetails>> RunUserCommandAsync(ClaimsPrincipal principal, Guid id, AdminUserCommand command)
    {
        var result = await (command switch
        {
            AdminUserCommand.Unlock => Admin.UnlockAsync(principal, id, CancellationToken.None),
            AdminUserCommand.Enable => Admin.SetEnabledAsync(principal, id, true, CancellationToken.None),
            _ => Admin.SetEnabledAsync(principal, id, false, CancellationToken.None),
        });
        if (result.Value is { } user)
        {
            await RecordFramedAsync($"{command switch { AdminUserCommand.Unlock => "unlocked", AdminUserCommand.Enable => "enabled", _ => "disabled" }} the account {user.Summary.SamAccountName}");
        }

        return result;
    }

    private static (string Title, string Message, string Yes) UserCommandPrompt(string name, AdminUserCommand command) => command switch
    {
        AdminUserCommand.Unlock => ("Unlock account?", $"{name} will be able to sign in again right away.", "Unlock"),
        AdminUserCommand.Enable => ("Enable account?", $"{name} will be able to sign in again.", "Enable"),
        _ => ("Disable account?", $"{name} won't be able to sign in until the account is enabled again. Anything already signed in keeps working until its session ends.", "Disable"),
    };

    private protected static string UserCommandDone(string name, AdminUserCommand command) => command switch
    {
        AdminUserCommand.Unlock => $"{name} is unlocked.",
        AdminUserCommand.Enable => $"{name} is enabled.",
        _ => $"{name} is disabled.",
    };

    /// <summary>
    /// Opens the reset password dialog for <paramref name="user"/> after making sure the sign-in is recent. Null when it was
    /// cancelled or couldn't open.
    /// </summary>
    private protected async Task<ResetPasswordDialog.Outcome?> ShowResetPasswordAsync(AdminUserDetails user, PasswordPolicy? policy = null)
    {
        if (await RefuseInFrameAsync(passwordForOthers: true) || !await EnsureRecentSignInAsync(required: true))
        {
            return null;
        }

        var principal = await GetUserAsync();
        var dialog = await Dialogs.ShowAsync<ResetPasswordDialog>(
            "Reset password",
            new DialogParameters<ResetPasswordDialog>
            {
                { x => x.User, user },
                { x => x.Policy, policy },
                { x => x.Principal, principal },
                { x => x.StillAllowed, Frame?.Framed == true ? () => Common.OwnWindowDialog.SetsPasswordsHere(Frame, FrameHost) && StillShownHere : null },
                // The dialog may stay open past the step-up window; the code is asked for again then, right before sending.
                { x => x.Confirm, Frame?.Framed == true ? () => ConfirmStepUpAsync(principal) : null },
                // Recorded when the password changes, not when the dialog closes (the page may be gone by then).
                { x => x.Changed, () => RecordFramedAsync($"reset the password of {user.Summary.SamAccountName}") },
            },
            new DialogOptions { MaxWidth = MaxWidth.Small, FullWidth = true, CloseOnEscapeKey = true });
        return await dialog.Result is { Canceled: false, Data: ResetPasswordDialog.Outcome outcome } ? outcome : null;
    }
}
