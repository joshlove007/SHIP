namespace Ship.Channel;

/// <summary>Who a session belongs to. The SID identifies the account; the names are for display.</summary>
public sealed record AccountSummary(string Sid, string SamAccountName, string UserPrincipalName, string DisplayName);

/// <summary>
/// Payload of <see cref="BrokerOperations.SignInWithPassword"/>. The portal session id ties the issued ticket to one
/// browser session.
/// </summary>
/// <param name="Enrolled">
/// Every account the portal saw with an authenticator app (<see cref="RememberedEnrollments"/>). When the broker has no
/// authenticator for the account it resolved, but it's one of these, the authenticator was lost and the sign-in is refused
/// rather than let in with just the password. It can only make sign-in stricter.
/// </param>
public sealed record PasswordSignInRequest(string Username, string Password, string PortalSessionId, RememberedEnrollments? Enrolled = null)
{
    // Records print every property by default; the password must never reach a log line.
    public override string ToString() => $"{nameof(PasswordSignInRequest)} {{ Username = {Username} }}";
}

/// <summary>A finished sign-in (a session ticket), or one that still needs a code from an authenticator app.</summary>
/// <param name="Ticket">Empty while <paramref name="SecondFactor"/> is set.</param>
/// <param name="ExpiresAt">When the ticket expires, or the second step when <paramref name="SecondFactor"/> is set.</param>
/// <param name="SecondFactor">Set when the sign-in isn't finished: the portal asks for a code (or a setup) and sends it with this challenge.</param>
/// <param name="RecoveryCodes">After an authenticator was set up while signing in: its recovery codes, to show once.</param>
/// <param name="AuthenticatorConfirmed">
/// The ticket was issued because a code from the account's stored authenticator (or one just set up) checked out, so the
/// account has one. False for every other ticket, including one issued without a code because authenticator apps were
/// turned off while the sign-in waited.
/// </param>
/// <param name="Amr">
/// What the ticket records about how the user signed in, in order (<see cref="AuthenticationMethodReferences"/>); null from
/// a broker that doesn't say. For later work such as step-up and an OIDC provider's <c>amr</c>.
/// </param>
/// <param name="ObjectGuid">The account's objectGUID, as the ticket records it; null when the broker doesn't know or say.</param>
/// <param name="MfaAt">When a second factor was proven, as the ticket records it; null when none was (or it isn't known when).</param>
public sealed record SignInResult(
    string Ticket,
    DateTimeOffset ExpiresAt,
    AccountSummary Account,
    AuthenticatorChallenge? SecondFactor = null,
    IReadOnlyList<string>? RecoveryCodes = null,
    bool AuthenticatorConfirmed = false,
    IReadOnlyList<string>? Amr = null,
    Guid? ObjectGuid = null,
    DateTimeOffset? MfaAt = null)
{
    public override string ToString() =>
        $"{nameof(SignInResult)} {{ Account = {Account.SamAccountName}, ExpiresAt = {ExpiresAt:O}, SecondFactor = {SecondFactor is not null}, RecoveryCodes = {RecoveryCodes?.Count}, AuthenticatorConfirmed = {AuthenticatorConfirmed} }}";
}

/// <summary>
/// The values a session ticket records for how the user signed in (its <c>amr</c>), named as in RFC 8176 so an OIDC
/// provider can pass them on.
/// </summary>
public static class AuthenticationMethodReferences
{
    /// <summary>The first proof: a password, or a Microsoft Entra sign-in.</summary>
    public const string Password = "pwd";

    /// <summary>A code from the account's authenticator app, or one of its recovery codes.</summary>
    public const string OneTimePassword = "otp";

    /// <summary>A passkey whose key isn't proved to be bound to hardware: a synced one, or any without verified attestation.</summary>
    public const string SoftwareKey = "swk";

    /// <summary>A passkey that verified attestation shows is bound to hardware and can't be synced. SHIP doesn't send it yet.</summary>
    public const string HardwareKey = "hwk";

    /// <summary>A second factor was proven: a code, a passkey on top of the password, or Entra's own MFA. Always last.</summary>
    public const string MultiFactor = "mfa";
}

/// <summary>Proof of a signed-in user: the broker-issued ticket and the portal session it was issued for.</summary>
public sealed record SessionRequest(string Ticket, string PortalSessionId)
{
    /// <summary>The longest client address the portal sends (an IPv6 address is at most 45 characters).</summary>
    public const int MaxClientAddressLength = 64;

    /// <summary>
    /// The browser's address as the portal saw it (after a trusted reverse proxy's X-Forwarded-For), sent with admin requests so
    /// the broker can apply <c>Admin:AllowedNetworks</c>; null when the portal doesn't know it for sure. The broker can only
    /// check what the portal reports.
    /// </summary>
    public string? ClientAddress { get; init; }

    /// <summary>
    /// The portal has no explicit list of trusted reverse proxies (<c>Ship:Hosting:TrustedProxyNetworks</c>), so it never
    /// vouches for a client address: with <c>Admin:AllowedNetworks</c> set, every admin request counts as outside.
    /// </summary>
    public bool NoTrustedProxies { get; init; }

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

/// <param name="PasswordApps">
/// The names of the app tiles this account may see that sign in with the same password (marked "uses your password" in the
/// broker policy's <c>AppTiles</c>), so the page can say where to sign in again. Empty when there are none or they can't be
/// worked out; the change itself never depends on it.
/// </param>
public sealed record PasswordChangeResult(AccountSummary Account, IReadOnlyList<string>? PasswordApps = null);
