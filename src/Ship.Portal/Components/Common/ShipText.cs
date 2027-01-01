using System.Globalization;
using Ship.Channel;

namespace Ship.Portal.Components.Common;

/// <summary>Wording and formatting every page shares, so the portal speaks with one voice.</summary>
internal static class ShipText
{
    public const string Unavailable = "SHIP can't reach the domain controller right now. Try again shortly.";
    public const string Busy = "The domain controller is busy. Try again in a moment.";
    public const string TooManyAttempts = "Too many attempts. Wait a minute and try again.";
    public const string PageExpired = "This page has expired. Reload it and try again.";
    public const string SomethingWentWrong = "Something went wrong. Try again.";
    public const string ConfirmItsYouToSave = "Nothing was saved: confirm it's you first, then try again.";
    public const string PasswordNotAllowed = "That password isn't allowed here. The list below says why; choose a different one.";
    public const string PasswordNotChecked = "SHIP couldn't check that password against known data breaches just now. Try again in a moment.";
    public const string OutsideAllowedNetworks = "The admin console is only available from your network.";
    public const string HelpdeskOutsideAllowedNetworks = "The helpdesk is only available from your network.";
    public const string OutsideAllowedNetworksDetail =
        "Your administrator has limited the directory admin console, the helpdesk and Settings to certain networks, and this connection isn't from one of them. Sign-in, password changes, My profile and People still work from here.";

    public const string UnavailableForEveryone = "This isn't working right now. Try again in a few minutes.";
    public const string BusyForEveryone = "Things are busy right now. Try again in a moment.";
    public const string NeedsUpdateForEveryone = "This isn't available yet. Ask your administrator to update SHIP.";

    /// <summary>What to say when the broker didn't take a new password: choose another, or only try again later.</summary>
    public static string PasswordRefusedMessage(IEnumerable<PasswordProblem> problems) =>
        problems.Any(PasswordCheck.Blocks) ? PasswordNotAllowed : PasswordNotChecked;

    /// <summary>The message for broker errors every page handles the same way, otherwise <paramref name="fallback"/>.</summary>
    public static string Describe(string? errorCode, string? fallback = null) => errorCode switch
    {
        BrokerErrorCodes.Unavailable => Unavailable,
        BrokerErrorCodes.Busy => Busy,
        BrokerErrorCodes.Throttled => TooManyAttempts,
        AdminErrorCodes.OutsideAllowedNetworks => OutsideAllowedNetworks,
        Embedding.ConfirmOnRefusal.Cancelled => Embedding.ConfirmOnRefusal.CancelledMessage,
        Embedding.FrameGuard.Refused => Embedding.FrameGuard.RefusedMessage,
        Embedding.FrameGuard.HostLost => Embedding.FrameGuard.HostLostMessage,
        _ => string.IsNullOrWhiteSpace(fallback) ? SomethingWentWrong : fallback,
    };

    /// <summary>
    /// <see cref="Describe"/> for the pages everyone uses (signing in, recovery, registration, My profile): no "domain
    /// controller" or "broker", which only mean something to an administrator.
    /// </summary>
    public static string DescribeForEveryone(string? errorCode, string? fallback = null) => errorCode switch
    {
        BrokerErrorCodes.Unavailable => UnavailableForEveryone,
        BrokerErrorCodes.Busy => BusyForEveryone,
        BrokerErrorCodes.UnknownOperation => NeedsUpdateForEveryone,
        _ => Describe(errorCode, fallback),
    };


    /// <summary>"Dec 7, 2026".</summary>
    public static string Date(DateTimeOffset? time, string none = "Never") =>
        time?.ToLocalTime().ToString("MMM d, yyyy", CultureInfo.InvariantCulture) ?? none;

    /// <summary>"9:32 PM".</summary>
    public static string Time(DateTimeOffset time) => time.ToLocalTime().ToString("h:mm tt", CultureInfo.InvariantCulture);

    /// <summary>"Dec 7, 2026, 9:32 PM".</summary>
    public static string DateTime(DateTimeOffset? time, string none = "Never") =>
        time?.ToLocalTime().ToString("MMM d, yyyy, h:mm tt", CultureInfo.InvariantCulture) ?? none;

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
    }

    /// <summary>"45 minutes", "1 hour", "2 days": the largest whole unit, rounded down, never less than one minute.</summary>
    public static string Duration(TimeSpan length) => length switch
    {
        { TotalHours: < 1 } => Unit(Math.Max((int)length.TotalMinutes, 1), "minute"),
        { TotalDays: < 1 } => Unit((int)length.TotalHours, "hour"),
        _ => Unit((int)length.TotalDays, "day"),
    };

    private static string Unit(int count, string unit) => $"{count} {(count == 1 ? unit : Plural(unit))}";

    private static string Plural(string unit) => unit == "person" ? "people" : unit + "s";

    /// <summary>What a search found, for screen readers: "No users found.", "1 user found.", "50 users found, and more on the next page."</summary>
    public static string Found(int count, bool more, string unit) =>
        count == 0 ? $"No {Plural(unit)} found." : $"{Unit(count, unit)} found{(more ? ", and more on the next page" : string.Empty)}.";

    /// <summary>"JL" for "Jordan Langley".</summary>
    public static string Initials(string? displayName)
    {
        var parts = (displayName ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var letters = parts.Length switch
        {
            0 => "?",
            1 => parts[0][..1],
            _ => string.Concat(parts[0][..1], parts[^1][..1]),
        };
        return letters.ToUpperInvariant();
    }
}
