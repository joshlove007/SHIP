namespace Ship.Channel;

/// <summary>Forgotten password: a one-time code sent by the broker to the account's recovery email, then a new password.</summary>
public static class RecoveryOperations
{
    /// <summary><see cref="RecoveryStartRequest"/> → <see cref="RecoveryStartResult"/>. Always the same answer, whatever the account.</summary>
    public const string Start = "recovery.start";

    /// <summary><see cref="RecoveryVerifyRequest"/> → <see cref="RecoveryVerifyResult"/>.</summary>
    public const string Verify = "recovery.verify";

    /// <summary><see cref="RecoveryResetRequest"/> → <see cref="RecoveryResetResult"/>.</summary>
    public const string Reset = "recovery.reset";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to password recovery. Generic ones (invalid session, invalid request) come from <see cref="BrokerErrorCodes"/>.</summary>
public static class RecoveryErrorCodes
{
    /// <summary>Recovery is turned off on the broker or mail isn't set up there. The user should contact an administrator.</summary>
    public const string Unavailable = "recovery_unavailable";

    /// <summary>The code is wrong, expired or used up, or there's no code for that username. Deliberately one code.</summary>
    public const string InvalidCode = "recovery_invalid_code";

    /// <summary>The reset token is missing, forged, expired, already used or belongs to another portal session.</summary>
    public const string InvalidToken = "recovery_invalid_token";
}

/// <summary>Asks the broker to email a code. The portal session id ties the later reset token to one browser session.</summary>
public sealed record RecoveryStartRequest(string Username, string PortalSessionId)
{
    public override string ToString() => $"{nameof(RecoveryStartRequest)} {{ Username = {Username} }}";
}

/// <summary>The same for every username, so it can't be used to find out which accounts exist or have a recovery email.</summary>
public sealed record RecoveryStartResult(string Message, int CodeLength, TimeSpan CodeLifetime);

public sealed record RecoveryVerifyRequest(string Username, string Code, string PortalSessionId)
{
    public override string ToString() => $"{nameof(RecoveryVerifyRequest)} {{ Username = {Username} }}";
}

/// <summary>
/// A short-lived, single-use token that allows one password reset for the account the code was sent to. The account
/// names are returned so the portal can check the new password against them; the code holder already proved control of
/// the account's recovery email.
/// </summary>
public sealed record RecoveryVerifyResult(string ResetToken, DateTimeOffset ExpiresAt, string SamAccountName, string DisplayName)
{
    public override string ToString() => $"{nameof(RecoveryVerifyResult)} {{ SamAccountName = {SamAccountName}, ExpiresAt = {ExpiresAt:O} }}";
}

public sealed record RecoveryResetRequest(string ResetToken, string PortalSessionId, string NewPassword)
{
    public override string ToString() => nameof(RecoveryResetRequest);
}

public sealed record RecoveryResetResult(string SamAccountName);
