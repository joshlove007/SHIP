using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.JSInterop;
using MudBlazor;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;

namespace Ship.Portal.Components.Admin;

/// <summary>What every directory admin page needs: the admin client, the user, and the same handling of session errors.</summary>
public abstract partial class AdminPageBase : ComponentBase
{
    [Inject]
    private protected AdminClient Admin { get; set; } = default!;

    [Inject]
    private protected NavigationManager Navigation { get; set; } = default!;

    [Inject]
    private protected ISnackbar Snackbar { get; set; } = default!;

    [Inject]
    private protected TimeProvider Time { get; set; } = default!;

    [Inject]
    private protected IDialogService Dialogs { get; set; } = default!;

    /// <summary>Whether the page is in a home portal's frame (see <see cref="EmbedStart"/>).</summary>
    [CascadingParameter]
    private Layout.EmbedStart? Embed { get; set; }

    /// <summary>Whether the page is in a home portal's frame, and what the browser guarantees about its host.</summary>
    private protected Layout.EmbedStart? Frame => Embed;

    /// <summary>The home portal this page is framed by, when known.</summary>
    [Inject]
    private protected Embedding.FrameHost FrameHost { get; set; } = default!;

    [Inject]
    private Embedding.FramedStepUp StepUp { get; set; } = default!;

    [Inject]
    private Embedding.InlineConfirm Inline { get; set; } = default!;

    [Inject]
    private Embedding.FramedAuditor FramedAudit { get; set; } = default!;

    /// <summary>
    /// For actions that only work in SHIP's own window unless everything works inside the host (LAPS and BitLocker secrets;
    /// deleting, renaming and restoring objects, and bulk changes), and another person's password (which also works in a host
    /// allowed both the console and the account and password pages): in a frame that doesn't allow it, says so and returns
    /// true, so the caller stops. What it lets through in a frame still asks first (<see cref="ConfirmDangerousAsync"/>).
    /// </summary>
    private protected Task<bool> RefuseInFrameAsync(bool passwordForOthers = false) =>
        Common.OwnWindowDialog.RefuseInFrameAsync(Embed, Dialogs, Navigation, FrameHost, passwordForOthers);

    /// <summary>
    /// Right before a dangerous change is sent, after its confirmation: in a frame, the person confirms it's them again (a code
    /// or their password) and everything must still work inside the host (<see cref="Embedding.FramedStepUp.ConfirmDangerousAsync"/>).
    /// Always true outside a frame.
    /// </summary>
    private protected async Task<bool> ConfirmDangerousAsync() =>
        Embed?.Framed != true || (StillShownHere && await StepUp.ConfirmDangerousAsync(await GetUserAsync(), Embed, Dialogs) && StillShownHere);

    /// <summary>Whether everything still works where this page is shown: true outside a frame (checked between the parts of a long change).</summary>
    private protected bool StillEverythingHere => Embed?.Framed != true || FrameHost.FullApp;

    /// <summary>
    /// A recent sign-in for an action that then asks <see cref="ConfirmDangerousAsync"/> in a frame: no separate code first.
    /// </summary>
    private protected Task<bool> EnsureRecentSignInBeforeConfirmingAsync(bool required, Action<ClaimsPrincipal>? keepDraft = null) =>
        EnsureRecentSignInAsync(required ? Capabilities?.RecentSignInUntil : DateTimeOffset.MaxValue, keepDraft);

    /// <summary>
    /// Right before a password for someone else is sent (after any code was typed): whether this frame's host may still set
    /// one (Dock 1.1 §12.2). When it may not, says so the usual way and returns false. Always true outside a frame.
    /// </summary>
    private protected async Task<bool> StillSetsPasswordsHereAsync()
    {
        if (Embed?.Framed == true)
        {
            // The pairings are read again: the host may have lost the option while the dialogs were open.
            await FrameHost.StillAsync(Embedding.FramedGrant.AccountConsole);
        }

        return !await RefuseInFrameAsync(passwordForOthers: true);
    }

    /// <summary>
    /// Right before a change is sent, after its confirmation (which may have stayed open a while): inside a home portal's
    /// frame, the step-up again when <paramref name="stepUp"/> (it passes at once within its window), and the host may still
    /// show the console. False, after saying why, when the change mustn't go ahead. Always true outside a frame.
    /// </summary>
    private protected async Task<bool> ConfirmAgainAsync(bool stepUp)
    {
        if (Embed?.Framed != true)
        {
            return true;
        }

        if (!StillShownHere)
        {
            Snackbar.Add("This portal can't show this part of SHIP any more. Open SHIP in its own window to do this.", Severity.Warning);
            return false;
        }

        if (stepUp && !(FrameHost.FullApp
                ? await StepUp.ConfirmDangerousAsync(await GetUserAsync(), Embed, Dialogs, fresh: false)
                : await ConfirmStepUpAsync(await GetUserAsync())))
        {
            return false;
        }

        // Checked after the last dialog, right before the change.
        if (!await FrameHost.StillAsync(Embedding.FramedGrant.Console) || !StillShownHere)
        {
            Snackbar.Add("This portal can't use SHIP's admin console any more. Open SHIP in its own window to do this.", Severity.Warning);
            return false;
        }

        return true;
    }

    /// <summary>
    /// Whether the host may still show this page's own part of SHIP (a Dock surface checks its grant); checked again right
    /// before a change is sent. Always true for normal pages.
    /// </summary>
    private protected virtual bool StillShownHere => true;

    /// <summary>Inside a home portal's frame, a code from the admin's authenticator app when the last one is too old (FramedStepUp).</summary>
    private protected Task<bool> ConfirmStepUpAsync(ClaimsPrincipal user) => StepUp.ConfirmAsync(user, Embed, Dialogs, Embedding.FramedGrant.Console);

    /// <summary>The broker call, with event 8028 recorded as soon as it succeeds inside a home portal's frame (even if the page moved on).</summary>
    private protected async Task<BrokerResult<T>> RecordedAsync<T>(Task<BrokerResult<T>> call, string action)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(call);
        var result = await call;
        if (result.Value is not null)
        {
            await RecordFramedAsync(action);
        }

        return result;
    }

    /// <summary>Records a sensitive change made inside a home portal's frame, with the host (event 8028); nothing outside one.</summary>
    private protected async Task RecordFramedAsync(string action) => FramedAudit.Record(Embed, await GetUserAsync(), action);

    [Inject]
    private IJSRuntime JS { get; set; } = default!;

    [Inject]
    private SessionActivity Activity { get; set; } = default!;

    /// <summary>Where the admin is in the console and how they got there (the trail behind back links).</summary>
    [Inject]
    private protected AdminShell Shell { get; set; } = default!;

    /// <summary>Tells the directory tree that objects were created, renamed, moved or deleted.</summary>
    [Inject]
    private protected DirectoryChanges DirectoryChanges { get; set; } = default!;

    [CascadingParameter]
    private Task<AuthenticationState> AuthenticationState { get; set; } = default!;

    /// <summary>Supplied by <see cref="AdminLayout"/>, which only renders pages for admins.</summary>
    [CascadingParameter]
    private protected AdminCapabilities? Capabilities { get; set; }

    /// <summary>Whether the session signed in recently enough for protected actions, as far as the portal knows.</summary>
    private protected bool HasRecentSignIn => Capabilities?.RecentSignInUntil is { } until && until > Time.GetUtcNow();

    private protected async Task<ClaimsPrincipal> GetUserAsync() => (await AuthenticationState).User;

    /// <summary>
    /// Deals with answers that take the admin somewhere else: an ended session, a needed re-sign-in, or lost admin rights.
    /// True when it navigated away.
    /// </summary>
    private protected bool TryHandleSessionError(ClaimsPrincipal user, string? errorCode, Action<ClaimsPrincipal>? keepDraft = null)
    {
        switch (errorCode)
        {
            case BrokerErrorCodes.InvalidSession:
                ShipAuthentication.EndRejectedSession(user, Activity, Navigation);
                return true;
            // Confirmed on the page, so nothing typed is lost; the admin does it again.
            case AdminErrorCodes.ReauthenticationRequired when Inline.CanAsk && Embed?.Framed != true:
                _ = InvokeAsync(() => Inline.HandleRefusalAsync(user, Dialogs, Embed, Snackbar));
                return true;
            case AdminErrorCodes.ReauthenticationRequired:
                keepDraft?.Invoke(user);
                Navigation.NavigateTo(AdminText.SignInAgainUrl(Navigation), forceLoad: true);
                return true;
            case AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled or AdminErrorCodes.OutsideAllowedNetworks:
                // The layout asks again and shows why the console isn't available.
                Admin.Forget(user);
                Navigation.NavigateTo(Navigation.Uri, forceLoad: true);
                return true;
            default:
                return false;
        }
    }

    /// <summary>
    /// Asks for a fresh sign-in before starting something the broker would refuse with an older one. False when it can't go
    /// ahead now. Inside a home portal's frame, a change that needs one also needs a code from the admin's authenticator app,
    /// when they have one (<see cref="Embedding.FramedStepUp"/>).
    /// </summary>
    private protected async Task<bool> EnsureRecentSignInAsync(bool required, Action<ClaimsPrincipal>? keepDraft = null) =>
        await EnsureRecentSignInAsync(required ? Capabilities?.RecentSignInUntil : DateTimeOffset.MaxValue, keepDraft) &&
        (!required || await StepUp.ConfirmAsync(await GetUserAsync(), Embed, Dialogs, Embedding.FramedGrant.Console));

    /// <summary>The same, for actions with their own recent sign-in limit (showing LAPS passwords and BitLocker keys): <paramref name="until"/> is when the session stops counting as recent.</summary>
    private protected async Task<bool> EnsureRecentSignInAsync(DateTimeOffset? until, Action<ClaimsPrincipal>? keepDraft = null)
    {
        // Asked here so a refusal later knows it can be confirmed on the page.
        _ = await Inline.CanAskAsync(await GetUserAsync(), Embed);
        if ((until is { } recent && recent > Time.GetUtcNow()) || Inline.JustConfirmed)
        {
            return true;
        }

        var inline = await Inline.AskAsync(await GetUserAsync(), Dialogs, Embed);
        if (inline != Embedding.InlineConfirmResult.Unavailable)
        {
            return inline == Embedding.InlineConfirmResult.Confirmed;
        }

        if (await Dialogs.ShowMessageBoxAsync(
                "Confirm it's you",
                "For your security, this needs a recent sign-in. Sign in again and you'll come straight back here.",
                yesText: "Sign in again", cancelText: "Cancel") == true)
        {
            keepDraft?.Invoke(await GetUserAsync());
            Navigation.NavigateTo(AdminText.SignInAgainUrl(Navigation), forceLoad: true);
        }

        return false;
    }

    /// <summary>Where this page is, as a sign-in sends the admin back to it: the key for <see cref="SavedDrafts"/>.</summary>
    private protected string DraftPage => "/" + Navigation.ToBaseRelativePath(Navigation.Uri);

    /// <summary>Keeps what the admin typed through a sign-in round trip (see <see cref="WizardDrafts"/>); never put a password in it.</summary>
    [Inject]
    private protected WizardDrafts SavedDrafts { get; set; } = default!;

    /// <summary>
    /// For a form that ends in an action needing a recent sign-in, called when it opens (interactive, before anything is
    /// typed): when the session isn't recent enough, offers the sign-in now, so nothing typed later is lost to it. Cancelling
    /// goes on with the form. True when the session is recent enough, or the setting doesn't ask for one.
    /// </summary>
    private protected async Task<bool> EnsureRecentSignInOnOpenAsync()
    {
        // Only for a sign-in that would leave the page: what can be confirmed on it is asked for when saving, and loses nothing.
        if (await Inline.CanAskAsync(await GetUserAsync(), Embed))
        {
            return true;
        }

        return await EnsureRecentSignInAsync(Capabilities?.RecentSignInUntil);
    }

    /// <summary>
    /// On a list just come back to from an object's page: scrolls that object's row into view and focuses its link, once
    /// the rows are there. Lists mark each row's link with data-ship-row.
    /// </summary>
    private protected async Task RevealReturnedRowAsync(IEnumerable<Guid>? shown = null)
    {
        if (Shell.TakeFocus(shown) is not { } id)
        {
            return;
        }

        try
        {
            await JS.InvokeVoidAsync("ship.revealRow", id.ToString("D"));
        }
        catch (Exception e) when (e is JSException or JSDisconnectedException)
        {
            // The list is still there, just not scrolled to the row.
        }
    }

    /// <summary>The dialog that makes a one-time invite link for the account.</summary>
    private protected async Task ShowInviteAsync(Guid id, string name)
    {
        var principal = await GetUserAsync();
        await Dialogs.ShowAsync<InviteDialog>("Invite " + name, new DialogParameters<InviteDialog>
        {
            { x => x.Principal, principal },
            { x => x.UserId, id },
            { x => x.Name, name },
            { x => x.Confirm, () => ConfirmAgainAsync(stepUp: true) },
            { x => x.SessionError, async code => TryHandleSessionError(await GetUserAsync(), code) },
        }, new DialogOptions { MaxWidth = MaxWidth.ExtraSmall, FullWidth = true });
    }

    private protected async Task CopyAsync(string text, string what = "Copied.")
    {
        try
        {
            await JS.InvokeVoidAsync("ship.copyText", text);
            Snackbar.Add(what, Severity.Info);
        }
        catch (JSException)
        {
            Snackbar.Add("The browser didn't allow copying.", Severity.Warning);
        }
    }

    /// <summary>Opens the object picker; the picked objects, or none when it was cancelled.</summary>
    private protected async Task<List<AdminObjectSummary>> PickAsync(string title, string actionText, IReadOnlyList<AdminObjectFilter> filters, bool multiple, IReadOnlySet<Guid>? exclude = null)
    {
        var dialog = await Dialogs.ShowAsync<ObjectPickerDialog>(title, new DialogParameters<ObjectPickerDialog>
        {
            { x => x.Principal, await GetUserAsync() },
            { x => x.Title, title },
            { x => x.ActionText, actionText },
            { x => x.Filters, filters },
            { x => x.Multiple, multiple },
            { x => x.Exclude, exclude ?? new HashSet<Guid>() },
        }, new DialogOptions { MaxWidth = MaxWidth.Small, FullWidth = true, CloseOnEscapeKey = true });
        return await dialog.Result is { Canceled: false, Data: List<AdminObjectSummary> picked } ? picked : [];
    }

    /// <summary>Reports a membership change: one message when it all worked, one per group that didn't. True when anything changed.</summary>
    private protected bool ReportMembership(ClaimsPrincipal user, BrokerResult<AdminMembershipChangeResult> result, string success)
    {
        if (result.Value is not { } value)
        {
            if (!TryHandleSessionError(user, result.ErrorCode))
            {
                Snackbar.Add(ShipText.Describe(result.ErrorCode, result.ErrorMessage), Severity.Error);
            }

            return false;
        }

        var failed = value.Groups.Where(group => !group.Done).ToList();
        if (failed.Count == 0)
        {
            Snackbar.Add(success, Severity.Success);
        }

        foreach (var group in failed)
        {
            Snackbar.Add($"{group.Name}: {ShipText.Describe(group.ErrorCode, group.ErrorMessage)}", Severity.Error);
        }

        return failed.Count < value.Groups.Count || failed.Any(group => group.PartlyDone);
    }

    /// <summary>
    /// Asks where <paramref name="items"/> go (in the directory tree) and moves them there, confirming first when the admin's
    /// own account is among them. True when anything moved.
    /// </summary>
    private protected async Task<bool> MoveObjectsAsync(IReadOnlyList<AdminObjectSummary> items)
    {
        if (items.Count == 0 || !await EnsureRecentSignInAsync(required: items.Any(item => item.IsProtected)))
        {
            return false;
        }

        var principal = await GetUserAsync();
        var what = items.Count == 1 ? items[0].Name : $"{items.Count} objects";
        var dialog = await Dialogs.ShowAsync<ContainerPickerDialog>($"Move {what}", new DialogParameters<ContainerPickerDialog>
        {
            { x => x.Principal, principal },
            { x => x.Title, $"Move {what}" },
            { x => x.ActionText, "Move here" },
            { x => x.Explanation, "Choose the OU or container to move to. Anything protected from accidental deletion stays where it is until that's cleared on its page." },
            { x => x.Exclude, items.Where(item => AdminObjectUi.IsContainer(item.Kind)).Select(item => item.Id).ToHashSet() },
        }, new DialogOptions { MaxWidth = MaxWidth.Small, FullWidth = true, CloseOnEscapeKey = true });
        if (await dialog.Result is not { Canceled: false, Data: AdminObjectSummary destination } ||
            !await ConfirmAgainAsync(stepUp: items.Any(item => item.IsProtected || AdminObjectUi.IsContainer(item.Kind))))
        {
            return false;
        }

        var moved = items.ToList();
        var result = await Admin.MoveAsync(principal, moved, destination.Id, confirmSelf: false, CancellationToken.None);
        if (result.ErrorCode == AdminLifecycleErrorCodes.SelfMoveUnconfirmed)
        {
            if (!await GuardedConfirmDialog.AskAsync(Dialogs, "Move your own account?", result.ErrorMessage ?? "This includes your own account.", "Move it anyway", "admin") ||
                !await ConfirmAgainAsync(stepUp: true))
            {
                return false;
            }

            result = await Admin.MoveAsync(principal, moved, destination.Id, confirmSelf: true, CancellationToken.None);
        }

        var place = destination.Kind == AdminObjectKind.Domain ? destination.Name : $"{destination.Location}/{destination.Name}";
        return ReportLifecycle(principal, result, items.Count == 1 ? $"{what} moved to {place}." : $"Moved to {place}.");
    }

    /// <summary>Reports a move or delete: one message when it all worked, one per object that didn't. True when anything was done.</summary>
    private protected bool ReportLifecycle(ClaimsPrincipal user, BrokerResult<AdminLifecycleResult> result, string success, Action<SnackbarOptions>? configure = null)
    {
        if (result.Value is not { } value)
        {
            if (!TryHandleSessionError(user, result.ErrorCode))
            {
                Snackbar.Add(ShipText.Describe(result.ErrorCode, result.ErrorMessage), Severity.Error);
            }

            return false;
        }

        var failed = value.Objects.Where(item => !item.Done).ToList();
        if (failed.Count < value.Objects.Count)
        {
            DirectoryChanges.Notify();
        }

        if (failed.Count == 0)
        {
            Snackbar.Add(success, Severity.Success, configure);
        }
        else if (failed.Count < value.Objects.Count)
        {
            Snackbar.Add($"{value.Objects.Count - failed.Count} of {value.Objects.Count} done.", Severity.Info);
        }

        foreach (var item in failed)
        {
            Snackbar.Add($"{item.Name}: {ShipText.Describe(item.ErrorCode, item.ErrorMessage)}", Severity.Error);
        }

        return failed.Count < value.Objects.Count;
    }
}

internal static class AdminText
{
    /// <summary>Sign-in that returns to the current page, for actions that need a recent sign-in.</summary>
    public static string SignInAgainUrl(NavigationManager navigation)
    {
        var returnUrl = "/" + navigation.ToBaseRelativePath(navigation.Uri);
        return $"{ShipAuthentication.SignInPath}?error={AdminErrorCodes.ReauthenticationRequired}&returnUrl={Uri.EscapeDataString(returnUrl)}";
    }
}
