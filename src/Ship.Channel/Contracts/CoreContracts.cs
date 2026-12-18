namespace Ship.Channel;

/// <summary>Who a session belongs to. The SID identifies the account; the names are for display.</summary>
public sealed record AccountSummary(string Sid, string SamAccountName, string UserPrincipalName, string DisplayName);

/// <summary>
/// Payload of <see cref="BrokerOperations.SignInWithPassword"/>. The portal session id ties the issued ticket to one
/// browser session.
/// </summary>
/// <param name="EnrolledSids">
/// Accounts the typed name could be that the portal saw with an authenticator app (at most <see cref="MaxEnrolledSids"/>).
/// When the broker has no authenticator for the account, but it's one of these, the authenticator was lost and the sign-in
/// is refused rather than let in with just the password. It can only make sign-in stricter.
/// </param>
public sealed record PasswordSignInRequest(string Username, string Password, string PortalSessionId, IReadOnlyList<string>? EnrolledSids = null)
{
    public const int MaxEnrolledSids = 10;

    // Records print every property by default; the password must never reach a log line.
    public override string ToString() => $"{nameof(PasswordSignInRequest)} {{ Username = {Username} }}";
}

/// <summary>A finished sign-in (a session ticket), or one that still needs a code from an authenticator app.</summary>
/// <param name="Ticket">Empty while <paramref name="SecondFactor"/> is set.</param>
/// <param name="ExpiresAt">When the ticket expires, or the second step when <paramref name="SecondFactor"/> is set.</param>
/// <param name="SecondFactor">Set when the sign-in isn't finished: the portal asks for a code (or a setup) and sends it with this challenge.</param>
/// <param name="RecoveryCodes">After an authenticator was set up while signing in: its recovery codes, to show once.</param>
public sealed record SignInResult(
    string Ticket, DateTimeOffset ExpiresAt, AccountSummary Account, AuthenticatorChallenge? SecondFactor = null, IReadOnlyList<string>? RecoveryCodes = null)
{
    public override string ToString() =>
        $"{nameof(SignInResult)} {{ Account = {Account.SamAccountName}, ExpiresAt = {ExpiresAt:O}, SecondFactor = {SecondFactor is not null}, RecoveryCodes = {RecoveryCodes?.Count} }}";
}

/// <summary>Proof of a signed-in user: the broker-issued ticket and the portal session it was issued for.</summary>
public sealed record SessionRequest(string Ticket, string PortalSessionId)
{
    public override string ToString() => nameof(SessionRequest);
}

/// <summary>A user's own directory entry, read by the broker as that user.</summary>
public sealed record UserProfile(
    AccountSummary Account,
    string DistinguishedName,
    string? GivenName,
    string? Surname,
    string? Initials,
    string? Mail,
    string? RecoveryEmail,
    string? Mobile,
    string? Title,
    string? Department,
    string? Company,
    IReadOnlyList<string> Groups,
    DateTimeOffset? PasswordLastSet,
    DateTimeOffset? PasswordExpires,
    bool PasswordNeverExpires,
    bool PasswordMustChange,
    string? PhotoDataUrl);

/// <summary>The domain's password rules, as configured in the Default Domain Policy.</summary>
/// <param name="Quality">SHIP's own rules on top of the domain's (the broker policy's <c>PasswordRules</c>); null from the directory itself.</param>
public sealed record PasswordPolicy(
    int MinimumLength, bool ComplexityRequired, int HistoryLength, TimeSpan MinimumAge, TimeSpan? MaximumAge, PasswordQualityRules? Quality = null);

/// <summary>
/// Payload of <see cref="BrokerOperations.ChangePassword"/>. Works for signed-in users and for expired passwords alike,
/// because the current password is the proof either way.
/// </summary>
public sealed record PasswordChangeRequest(string Username, string CurrentPassword, string NewPassword)
{
    public override string ToString() => $"{nameof(PasswordChangeRequest)} {{ Username = {Username} }}";
}

public sealed record PasswordChangeResult(AccountSummary Account);
