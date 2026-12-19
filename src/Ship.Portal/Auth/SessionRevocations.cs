using System.Security.Claims;

namespace Ship.Portal.Auth;

/// <summary>
/// Every way sessions are signed out besides signing out yourself, each with its own event: from "Where you're signed in",
/// after a password change or reset, by an admin, and with a "Wasn't me" link. Sessions are matched by the account's SID
/// as the broker reported it, so an alias can't miss one.
/// </summary>
internal sealed partial class SessionRevocations(SessionActivity activity, ILogger<SessionRevocations> logger)
{
    /// <summary>The user signed out one of their other sessions. False when it isn't theirs or already ended.</summary>
    public bool SignOutOne(ClaimsPrincipal user, string id)
    {
        ArgumentNullException.ThrowIfNull(user);
        // Their own session goes through the normal sign-out, which also clears the cookie.
        if (OwnSession(user) is { } own && SessionActivity.IdOf(own) == id)
        {
            return false;
        }

        if (!activity.EndOne(user.FindFirstValue(ClaimTypes.PrimarySid), id))
        {
            return false;
        }

        var name = NameOf(user);
        LogSignedOutOne(logger, name);
        return true;
    }

    /// <summary>The user signed out everywhere but here.</summary>
    public int SignOutOthers(ClaimsPrincipal user)
    {
        ArgumentNullException.ThrowIfNull(user);
        var count = activity.EndAll(user.FindFirstValue(ClaimTypes.PrimarySid), null, OwnSession(user));
        var name = NameOf(user);
        LogSignedOutOthers(logger, name, count);
        return count;
    }

    /// <summary>
    /// After someone changed their own password: every session of the account ends, except the one they did it from when
    /// they were signed in as that account.
    /// </summary>
    public int PasswordChanged(string sid, string account, ClaimsPrincipal? user)
    {
        var count = activity.EndAll(sid, account, KeepFor(user, sid));
        LogPasswordChanged(logger, account, count);
        return count;
    }

    /// <summary>After a reset with "Forgot password": every session of the account ends (by username when an older broker sent no SID).</summary>
    public int PasswordRecovered(string? sid, string account) => PasswordSetSignedOut(sid, account, "Forgot password");

    /// <summary>
    /// A reset with "Forgot password" whose answer never came back (the broker timed out or failed after it was sent): the
    /// password may have been set, so every session of the account the code or answers were checked for ends, by username.
    /// </summary>
    public int PasswordMaybeRecovered(string account)
    {
        var count = activity.EndAll(null, account, null);
        LogPasswordMaybeRecovered(logger, account, count);
        return count;
    }

    /// <summary>
    /// After someone set their password with a set-password link from the helpdesk: every session of the account ends (by
    /// username when an older broker sent no SID).
    /// </summary>
    public int PasswordSetWithLink(string? sid, string account) => PasswordSetSignedOut(sid, account, "a set-password link from the helpdesk");

    /// <summary>
    /// After an admin or the helpdesk reset the account's password: its sessions end (the admin's own stays when they reset
    /// their own). By username only when an older broker sent no SID (<paramref name="sid"/> null).
    /// </summary>
    public int PasswordResetByAdmin(ClaimsPrincipal admin, string? sid, string account)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var count = activity.EndAll(sid, account, sid is null ? null : KeepFor(admin, sid));
        var name = NameOf(admin);
        LogPasswordResetByAdmin(logger, name, account, count);
        return count;
    }

    /// <summary>
    /// An admin chose "Sign out all sessions" for the account (the broker allowed it and recorded it): all of them end, the
    /// admin's own too when it's their own account, as the button says.
    /// </summary>
    public int SignOutByAdmin(ClaimsPrincipal admin, string sid, string account)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var count = activity.EndAll(sid, null, null);
        var name = NameOf(admin);
        LogSignedOutByAdmin(logger, name, account, count);
        return count;
    }

    /// <summary>Someone used a "Wasn't me" link the broker accepted: every session of the account ends.</summary>
    public int SecureAccount(string sid, string account)
    {
        var count = activity.EndAll(sid, null, null);
        LogSecured(logger, account, count);
        return count;
    }

    private int PasswordSetSignedOut(string? sid, string account, string how)
    {
        var count = activity.EndAll(sid, account, null);
        LogPasswordRecovered(logger, account, how, count);
        return count;
    }

    private static string? OwnSession(ClaimsPrincipal user) =>
        user.Identity?.IsAuthenticated == true ? user.FindFirstValue(ShipClaims.PortalSession) : null;

    private static string? KeepFor(ClaimsPrincipal? user, string sid) =>
        user is not null && string.Equals(user.FindFirstValue(ClaimTypes.PrimarySid), sid, StringComparison.OrdinalIgnoreCase) ? OwnSession(user) : null;

    private static string NameOf(ClaimsPrincipal user) => user.Identity?.Name ?? "someone";

    [LoggerMessage(EventId = 5210, Level = LogLevel.Information, Message = "{Account} signed out one of their other sessions.")]
    private static partial void LogSignedOutOne(ILogger logger, string account);

    [LoggerMessage(EventId = 5211, Level = LogLevel.Information, Message = "{Account} signed out everywhere else: {Count} sessions ended.")]
    private static partial void LogSignedOutOthers(ILogger logger, string account, int count);

    [LoggerMessage(EventId = 5212, Level = LogLevel.Information, Message = "{Account} changed their password: {Count} other sessions ended.")]
    private static partial void LogPasswordChanged(ILogger logger, string account, int count);

    [LoggerMessage(EventId = 5213, Level = LogLevel.Information, Message = "The password of {Account} was set without signing in, with {How}: {Count} sessions ended.")]
    private static partial void LogPasswordRecovered(ILogger logger, string account, string how, int count);

    [LoggerMessage(EventId = 5214, Level = LogLevel.Information, Message = "Admin {Admin} reset the password of {Account}: {Count} sessions ended.")]
    private static partial void LogPasswordResetByAdmin(ILogger logger, string admin, string account, int count);

    [LoggerMessage(EventId = 5215, Level = LogLevel.Warning, Message = "Admin {Admin} signed {Account} out of SHIP everywhere: {Count} sessions ended.")]
    private static partial void LogSignedOutByAdmin(ILogger logger, string admin, string account, int count);

    [LoggerMessage(EventId = 5220, Level = LogLevel.Warning, Message = "A reset of the password of {Account} with Forgot password got no answer from the broker, so it may have been set: {Count} sessions ended to be safe.")]
    private static partial void LogPasswordMaybeRecovered(ILogger logger, string account, int count);

    [LoggerMessage(EventId = 5216, Level = LogLevel.Warning, Message = "{Account} secured their account with a \"Wasn't me\" link: {Count} sessions ended.")]
    private static partial void LogSecured(ILogger logger, string account, int count);
}
