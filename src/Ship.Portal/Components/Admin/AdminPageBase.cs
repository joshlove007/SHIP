using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MudBlazor;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Components.Admin;

/// <summary>What every directory admin page needs: the admin client, the user, and the same handling of session errors.</summary>
public abstract class AdminPageBase : ComponentBase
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
    private SessionActivity Activity { get; set; } = default!;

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
    private protected bool TryHandleSessionError(ClaimsPrincipal user, string? errorCode)
    {
        switch (errorCode)
        {
            case BrokerErrorCodes.InvalidSession:
                ShipAuthentication.EndRejectedSession(user, Activity, Navigation);
                return true;
            case AdminErrorCodes.ReauthenticationRequired:
                Navigation.NavigateTo(AdminText.SignInAgainUrl(Navigation), forceLoad: true);
                return true;
            case AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled:
                Admin.Forget(user);
                Navigation.NavigateTo(Navigation.Uri, forceLoad: true);
                return true;
            default:
                return false;
        }
    }
}

internal static class AdminText
{
    public static string Describe(string? errorCode, string? message) => errorCode switch
    {
        BrokerErrorCodes.Unavailable => "SHIP can't reach the domain controller right now. Try again shortly.",
        BrokerErrorCodes.Busy => "The domain controller is busy. Try again in a moment.",
        _ => string.IsNullOrWhiteSpace(message) ? "Something went wrong. Try again." : message,
    };

    /// <summary>Sign-in that returns to the current page, for actions that need a recent sign-in.</summary>
    public static string SignInAgainUrl(NavigationManager navigation)
    {
        var returnUrl = "/" + navigation.ToBaseRelativePath(navigation.Uri);
        return $"{ShipAuthentication.SignInPath}?error={AdminErrorCodes.ReauthenticationRequired}&returnUrl={Uri.EscapeDataString(returnUrl)}";
    }

    public static string Initials(string displayName)
    {
        var parts = displayName.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var letters = parts.Length switch
        {
            0 => "?",
            1 => parts[0][..1],
            _ => string.Concat(parts[0][..1], parts[^1][..1]),
        };
        return letters.ToUpperInvariant();
    }

    public static string Date(DateTimeOffset? time, string none = "Never") =>
        time?.ToLocalTime().ToString("d MMM yyyy, HH:mm", CultureInfo.InvariantCulture) ?? none;

    /// <summary>"3 days ago", "in 2 hours", "just now".</summary>
    public static string Relative(DateTimeOffset time, DateTimeOffset now)
    {
        var span = time - now;
        var length = span.Duration();
        var text = length switch
        {
            { TotalMinutes: < 1 } => null,
            { TotalHours: < 1 } => Unit((int)length.TotalMinutes, "minute"),
            { TotalDays: < 1 } => Unit((int)length.TotalHours, "hour"),
            { TotalDays: < 60 } => Unit((int)length.TotalDays, "day"),
            { TotalDays: < 730 } => Unit((int)(length.TotalDays / 30.4), "month"),
            _ => Unit((int)(length.TotalDays / 365.25), "year"),
        };
        return text is null ? "just now" : span < TimeSpan.Zero ? $"{text} ago" : $"in {text}";

        static string Unit(int count, string unit) => $"{count} {unit}{(count == 1 ? string.Empty : "s")}";
    }
}
