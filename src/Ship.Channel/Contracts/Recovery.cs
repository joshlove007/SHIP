namespace Ship.Channel;

/// <summary>
/// Forgotten password: the account proves itself with the methods its recovery profile asks for (a one-time code sent by
/// the broker to the recovery email, security questions, or both), then sets a new password.
/// </summary>
public static class RecoveryOperations
{
    /// <summary><see cref="RecoveryStartRequest"/> → <see cref="RecoveryStartResult"/>. Always the same answer, whatever the account.</summary>
    public const string Start = "recovery.start";

    /// <summary><see cref="RecoveryVerifyRequest"/> → <see cref="RecoveryVerifyResult"/>.</summary>
    public const string Verify = "recovery.verify";

    /// <summary><see cref="RecoveryResetRequest"/> → <see cref="RecoveryResetResult"/>.</summary>
    public const string Reset = "recovery.reset";

    /// <summary>
    /// <see cref="RecoveryUnlockRequest"/> → <see cref="RecoveryUnlockResult"/>: with the same token as a reset, clears a
    /// lockout and leaves the password as it is.
    /// </summary>
    public const string Unlock = "recovery.unlock";

    /// <summary>
    /// <see cref="SessionRequest"/> → <see cref="RecoverySetupStatus"/>: whether the signed-in user still has to set up, or
    /// check, the ways their recovery profile needs.
    /// </summary>
    public const string SetupStatus = "recovery.setup.status";

    /// <summary><see cref="SessionRequest"/> → <see cref="RecoverySetupStatus"/>: "not now", at most as often as the profile allows.</summary>
    public const string SetupSkip = "recovery.setup.skip";

    /// <summary><see cref="SessionRequest"/> → <see cref="RecoverySetupStatus"/>: "these are still mine" for the yearly check.</summary>
    public const string SetupConfirm = "recovery.setup.confirm";

    /// <summary>
    /// <see cref="RecoveryQuestionsRequest"/> → <see cref="RecoveryQuestionsResult"/>: the security questions to answer
    /// before any other proof. Always questions, whatever the account, so it can't be used to find accounts.
    /// </summary>
    public const string Questions = "recovery.questions";

    /// <summary><see cref="RecoveryAnswerRequest"/> → <see cref="RecoveryVerifyResult"/>.</summary>
    public const string Answer = "recovery.answer";

    /// <summary>
    /// <see cref="RecoveryAuthenticatorRequest"/> → <see cref="RecoveryVerifyResult"/>: a code from the account's
    /// authenticator app (or one of its recovery codes). Every failure looks the same, whatever the account.
    /// </summary>
    public const string Authenticator = "recovery.authenticator";

    /// <summary>
    /// <see cref="RecoveryUsernameRequest"/> → <see cref="RecoveryUsernameResult"/>: "Forgot your username?". Emails the
    /// username to the recovery email when exactly one account that may use recovery has it. Always the same answer, after
    /// the same time, whatever the address.
    /// </summary>
    public const string Username = "recovery.username";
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

    /// <summary>
    /// The answers were wrong, the account can't use security questions here, or there were too many wrong answers lately.
    /// Deliberately one code.
    /// </summary>
    public const string InvalidAnswers = "recovery_invalid_answers";

    /// <summary>
    /// After a correct code: the account also needs security questions but has none set up. Only said once the code
    /// proved control of the recovery email.
    /// </summary>
    public const string MethodUnavailable = "recovery_method_unavailable";

    /// <summary>
    /// The authenticator code is wrong or was already used, the account has no authenticator here, or codes are paused
    /// after too many wrong ones. Deliberately one code.
    /// </summary>
    public const string InvalidAuthenticatorCode = "recovery_invalid_authenticator_code";
}

/// <summary>How a recovery code is sent (<see cref="RecoveryStartRequest.Via"/>, <see cref="RecoveryVerifyRequest.Via"/>).</summary>
public static class RecoveryCodeVia
{
    /// <summary>To the recovery email (the default).</summary>
    public const string Email = "email";

    /// <summary>To the push channel the user confirmed in My profile (ntfy, Gotify, Pushover, Telegram or Signal).</summary>
    public const string Push = "push";

    /// <summary>True for <see cref="Email"/>, <see cref="Push"/> or null (email).</summary>
    public static bool IsValid(string? via) => via is null or Email or Push;
}

/// <summary>
/// Asks the broker to send a code: by email, or with <paramref name="Via"/> <see cref="RecoveryCodeVia.Push"/> to the
/// user's confirmed push channel. The portal session id ties the later reset token to one browser session.
/// </summary>
public sealed record RecoveryStartRequest(string Username, string PortalSessionId, string? Via = null)
{
    public override string ToString() => $"{nameof(RecoveryStartRequest)} {{ Username = {Username}, Via = {Via} }}";
}

/// <summary>
/// The same for every username, so it can't be used to find out which accounts exist or have a recovery email.
/// <paramref name="CodeOffered"/> and <paramref name="QuestionsOffered"/> describe the broker's policy as a whole (does any
/// recovery profile use email codes, can any start with security questions), never the account. So do
/// <paramref name="AuthenticatorOffered"/> (does any profile take a code from an authenticator app) and
/// <paramref name="PushOffered"/> (does any profile send codes to a push channel, and is one turned on).
/// </summary>
public sealed record RecoveryStartResult(
    string Message, int CodeLength, TimeSpan CodeLifetime, bool CodeOffered = true, bool QuestionsOffered = false, bool AuthenticatorOffered = false,
    bool PushOffered = false);

/// <param name="Via"><see cref="RecoveryCodeVia.Push"/> for a code sent to the push channel; email otherwise.</param>
public sealed record RecoveryVerifyRequest(string Username, string Code, string PortalSessionId, string? Via = null)
{
    public override string ToString() => $"{nameof(RecoveryVerifyRequest)} {{ Username = {Username}, Via = {Via} }}";
}

/// <summary>
/// The answer to a correct code or correct security answers. When the account's recovery profile is satisfied,
/// <see cref="ResetToken"/> is a short-lived, single-use token that allows one password reset. Otherwise it is null and
/// the next step is named: <see cref="Questions"/> to answer, <see cref="CodeNeeded"/> for the emailed code,
/// <see cref="AuthenticatorNeeded"/> for a code from the authenticator app, or <see cref="PushNeeded"/> for a code sent to
/// the push channel (the portal asks for it with <see cref="RecoveryCodeVia.Push"/>). The account
/// names are returned so the portal can check the new password against them; the caller already proved something only
/// the account's owner should have.
/// </summary>
/// <param name="ExpiresAt">When the token, or the progress made so far, expires.</param>
/// <param name="CanReset">With a token: it may set a new password (<see cref="RecoveryOperations.Reset"/>).</param>
/// <param name="CanUnlock">With a token: it may clear a lockout without a new password (<see cref="RecoveryOperations.Unlock"/>).</param>
public sealed record RecoveryVerifyResult(
    string? ResetToken,
    DateTimeOffset ExpiresAt,
    string SamAccountName,
    string DisplayName,
    IReadOnlyList<RecoveryQuestion>? Questions = null,
    bool CodeNeeded = false,
    bool AuthenticatorNeeded = false,
    bool PushNeeded = false,
    bool CanReset = true,
    bool CanUnlock = false)
{
    public override string ToString() =>
        $"{nameof(RecoveryVerifyResult)} {{ SamAccountName = {SamAccountName}, ExpiresAt = {ExpiresAt:O}, Complete = {ResetToken is not null}, CodeNeeded = {CodeNeeded}, AuthenticatorNeeded = {AuthenticatorNeeded}, PushNeeded = {PushNeeded} }}";
}

/// <summary>A security question to answer. Its text is also its identifier in <see cref="RecoveryAnswer"/>.</summary>
public sealed record RecoveryQuestion(string Text);

public sealed record RecoveryQuestionsRequest(string Username, string PortalSessionId)
{
    public override string ToString() => $"{nameof(RecoveryQuestionsRequest)} {{ Username = {Username} }}";
}

/// <summary>
/// The questions to answer. For accounts that can't use security questions at this point they are decoys, picked the same
/// way every time for that username, so this never tells whether an account exists or has answers.
/// </summary>
public sealed record RecoveryQuestionsResult(IReadOnlyList<RecoveryQuestion> Questions);

public sealed record RecoveryAnswer(string Question, string Answer)
{
    public override string ToString() => $"{nameof(RecoveryAnswer)} {{ Question = {Question} }}";
}

/// <summary>Answers to the questions from <see cref="RecoveryOperations.Questions"/> or from an earlier <see cref="RecoveryVerifyResult"/>.</summary>
public sealed record RecoveryAnswerRequest(string Username, string PortalSessionId, IReadOnlyList<RecoveryAnswer> Answers)
{
    public override string ToString() => $"{nameof(RecoveryAnswerRequest)} {{ Username = {Username}, Answers = {Answers?.Count} }}";
}

/// <summary>Payload of <see cref="RecoveryOperations.Authenticator"/>.</summary>
public sealed record RecoveryAuthenticatorRequest(string Username, string PortalSessionId, string Code)
{
    public override string ToString() => $"{nameof(RecoveryAuthenticatorRequest)} {{ Username = {Username} }}";
}

public sealed record RecoveryResetRequest(string ResetToken, string PortalSessionId, string NewPassword)
{
    public override string ToString() => nameof(RecoveryResetRequest);
}

/// <param name="UpdateQuestions">
/// The security answers that were used are stored in PWM's older format; the user should save them again in My profile
/// so SHIP can protect them better.
/// </param>
/// <param name="Sid">The account's SID, so the portal can sign out its other sessions (null from older brokers).</param>
public sealed record RecoveryResetResult(string SamAccountName, bool UpdateQuestions = false, string? Sid = null);

public sealed record RecoveryUnlockRequest(string ResetToken, string PortalSessionId)
{
    public override string ToString() => nameof(RecoveryUnlockRequest);
}

public sealed record RecoveryUnlockResult(string SamAccountName);

/// <summary>Payload of <see cref="RecoveryOperations.Username"/>: the recovery email someone remembers.</summary>
public sealed record RecoveryUsernameRequest(string Email)
{
    public const int MaxEmailLength = 254;

    // The address is personal data, so logs only see that one was given.
    public override string ToString() => nameof(RecoveryUsernameRequest);
}

/// <summary>The same for every address, so it can't be used to find out which addresses belong to accounts.</summary>
public sealed record RecoveryUsernameResult(string Message);

/// <summary>The names of <see cref="RecoverySetupWay.Method"/>.</summary>
public static class RecoverySetupMethods
{
    public const string Email = "email";
    public const string Push = "push";
    public const string Questions = "questions";
    public const string Authenticator = "authenticator";
}

/// <summary>One way the person's recovery profile accepts, and whether they have it set up.</summary>
public sealed record RecoverySetupWay(string Method, bool Required, bool Ready);

/// <param name="Applies">The person's recovery profile asks for set-up at sign-in, and they can do it.</param>
/// <param name="Complete">What they have set up meets the profile.</param>
/// <param name="ConfirmDue">A year has passed since they set it up or last said it's still right.</param>
/// <param name="SkipsLeft">How often "not now" still works.</param>
/// <param name="Skipped">This session already said "not now".</param>
/// <param name="OptionalNeeded">How many of the ways that aren't required are needed.</param>
public sealed record RecoverySetupStatus(
    bool Applies, bool Complete, bool ConfirmDue, int SkipsLeft, bool Skipped, int OptionalNeeded, IReadOnlyList<RecoverySetupWay> Ways)
{
    public static RecoverySetupStatus NotAsked { get; } = new(false, true, false, 0, false, 0, []);

    /// <summary>Whether the sign-in should stop at the set-up page.</summary>
    public bool Due => Applies && (!Complete || ConfirmDue) && !Skipped;
}
