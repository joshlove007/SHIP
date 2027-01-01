namespace Ship.Channel;

/// <summary>
/// An authenticator app (TOTP, RFC 6238): setting one up in My profile, and the second step of signing in. The secret is
/// only ever sent while it is being set up; after that it never leaves the broker.
/// </summary>
public static class AuthenticatorOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="AuthenticatorStatus"/>.</summary>
    public const string Mine = "authenticator.mine";

    /// <summary><see cref="SessionRequest"/> → <see cref="AuthenticatorSetup"/>: a new secret to scan. Needs a recent sign-in.</summary>
    public const string BeginSetup = "authenticator.setup.begin";

    /// <summary><see cref="AuthenticatorConfirmRequest"/> → <see cref="AuthenticatorSaved"/>: saves the new secret once a code from it works.</summary>
    public const string ConfirmSetup = "authenticator.setup.confirm";

    /// <summary><see cref="SessionRequest"/> → <see cref="AuthenticatorSaved"/>: replaces the recovery codes. Needs a recent sign-in.</summary>
    public const string NewRecoveryCodes = "authenticator.recoveryCodes";

    /// <summary><see cref="SessionRequest"/> → <see cref="AuthenticatorStatus"/>. Needs a recent sign-in; refused when the policy requires one.</summary>
    public const string Remove = "authenticator.remove";

    /// <summary><see cref="AuthenticatorSignInRequest"/> → <see cref="SignInResult"/>: the code that finishes a sign-in.</summary>
    public const string SignInVerify = "authenticator.signIn.verify";

    /// <summary>
    /// <see cref="AuthenticatorChallengeRequest"/> → <see cref="AuthenticatorSetup"/>: for a sign-in that must set an
    /// authenticator up before it can finish.
    /// </summary>
    public const string SignInSetup = "authenticator.signIn.setup";

    /// <summary>
    /// <see cref="AuthenticatorStepUpRequest"/> → <see cref="AuthenticatorStepUpResult"/>: asked before a sensitive change made
    /// inside a home portal's frame. A current code from the signed-in user's own app (not a recovery code); or, only for
    /// someone with no authenticator app, their current password. Wrong codes count towards the same pause as signing in,
    /// wrong passwords like a wrong sign-in.
    /// </summary>
    public const string StepUp = "authenticator.stepUp";
}

/// <summary>Payload of <see cref="AuthenticatorOperations.StepUp"/>: exactly one of a code or a password.</summary>
/// <param name="Record">
/// Count it as the session's "Confirm it's you" confirm: SHIP's own dialog on its own pages. Never for a framed step-up.
/// </param>
public sealed record AuthenticatorStepUpRequest(SessionRequest Session, string? Code = null, string? Password = null, bool Record = false)
{
    public override string ToString() => nameof(AuthenticatorStepUpRequest);
}

/// <summary>A code or password checked for <see cref="AuthenticatorOperations.StepUp"/>.</summary>
/// <param name="CheckedAt">When the broker accepted it.</param>
public sealed record AuthenticatorStepUpResult(DateTimeOffset CheckedAt);

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to authenticator apps. Generic ones come from <see cref="BrokerErrorCodes"/>.</summary>
public static class AuthenticatorErrorCodes
{
    /// <summary>Authenticator apps are turned off in the broker's policy.</summary>
    public const string Disabled = "authenticator_disabled";

    /// <summary>The code is wrong, was already used, or codes are paused after too many wrong ones. Deliberately one code.</summary>
    public const string InvalidCode = "authenticator_invalid_code";

    /// <summary>The change needs a more recent sign-in. The portal sends the user back through sign-in.</summary>
    public const string ReauthenticationRequired = "authenticator_reauth_required";

    /// <summary>The broker couldn't store the authenticator (for example the directory refused the attribute).</summary>
    public const string NotSaved = "authenticator_not_saved";

    /// <summary>The policy requires an authenticator for this account, so it can't be removed (only replaced).</summary>
    public const string Required = "authenticator_required";

    /// <summary>The sign-in waiting for a code is unknown, expired, used up or belongs to another browser session. Sign in again.</summary>
    public const string ChallengeExpired = "authenticator_challenge_expired";

    /// <summary>The setup being confirmed has expired or was never started. Start again.</summary>
    public const string SetupExpired = "authenticator_setup_expired";

    /// <summary>The account must use its authenticator, but the stored one can't be read or checked right now. An admin can reset it.</summary>
    public const string Unavailable = "authenticator_unavailable";
}

/// <summary>The signed-in user's authenticator app. Never contains the secret.</summary>
/// <param name="Enabled">False when the broker's policy turns authenticator apps off; nothing else is filled in then.</param>
/// <param name="Required">The policy requires this account to use one at sign-in.</param>
/// <param name="RequiredFrom">When <paramref name="Required"/>: from when sign-in insists on it (null: already).</param>
/// <param name="AskedAtSignIn">Signing in asks for a code once one is set up.</param>
/// <param name="Unreadable">One is stored but the broker can't read it (damaged, or from PWM with its own encryption).</param>
/// <param name="RecentSignInUntil">Until when this session may make changes without signing in again.</param>
public sealed record AuthenticatorStatus(
    bool Enabled,
    bool IsSet,
    DateTimeOffset? SetAt,
    int RecoveryCodesLeft,
    bool Required,
    DateTimeOffset? RequiredFrom,
    bool AskedAtSignIn,
    bool Unreadable,
    DateTimeOffset? RecentSignInUntil)
{
    /// <summary>Whether this session may confirm it's them in SHIP's dialog (not a Microsoft sign-in, which confirms there).</summary>
    public bool ConfirmHere { get; init; }
}

/// <summary>A new secret to add to an authenticator app, as a QR code (<see cref="OtpAuthUri"/>) or typed in (<see cref="Secret"/>).</summary>
/// <param name="Secret">Base32, as authenticator apps expect it.</param>
/// <param name="ExpiresAt">Confirm with a code before then, or start again.</param>
public sealed record AuthenticatorSetup(string Secret, string OtpAuthUri, string Issuer, string AccountName, int Digits, int PeriodSeconds, DateTimeOffset ExpiresAt)
{
    public override string ToString() => $"{nameof(AuthenticatorSetup)} {{ AccountName = {AccountName}, ExpiresAt = {ExpiresAt:O} }}";
}

/// <summary>Payload of <see cref="AuthenticatorOperations.ConfirmSetup"/>: a code from the app, proving it holds the new secret.</summary>
public sealed record AuthenticatorConfirmRequest(SessionRequest Session, string Code)
{
    public override string ToString() => nameof(AuthenticatorConfirmRequest);
}

/// <summary>The authenticator after a change, with the recovery codes to show once (they're stored only as hashes).</summary>
public sealed record AuthenticatorSaved(AuthenticatorStatus Status, IReadOnlyList<string> RecoveryCodes)
{
    public override string ToString() => $"{nameof(AuthenticatorSaved)} {{ Status = {Status}, RecoveryCodes = {RecoveryCodes?.Count} }}";
}

/// <summary>
/// A sign-in that proved the password (or Entra) but still needs a code from the account's authenticator app, or must set
/// one up first (<see cref="SetupRequired"/>). The token works only for the portal session that signed in.
/// </summary>
/// <param name="PasskeyAllowed">The account has a passkey that may be used instead of the code (<see cref="PasskeyOperations.SignInBegin"/>).</param>
public sealed record AuthenticatorChallenge(string Token, DateTimeOffset ExpiresAt, bool SetupRequired, bool PasskeyAllowed = false)
{
    public override string ToString() => $"{nameof(AuthenticatorChallenge)} {{ ExpiresAt = {ExpiresAt:O}, SetupRequired = {SetupRequired}, PasskeyAllowed = {PasskeyAllowed} }}";
}

/// <summary>Payload of <see cref="AuthenticatorOperations.SignInVerify"/>. <see cref="Code"/> may also be a recovery code.</summary>
public sealed record AuthenticatorSignInRequest(string Challenge, string PortalSessionId, string Code)
{
    public override string ToString() => nameof(AuthenticatorSignInRequest);
}

/// <summary>Payload of <see cref="AuthenticatorOperations.SignInSetup"/>.</summary>
public sealed record AuthenticatorChallengeRequest(string Challenge, string PortalSessionId)
{
    public override string ToString() => nameof(AuthenticatorChallengeRequest);
}
