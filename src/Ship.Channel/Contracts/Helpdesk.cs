namespace Ship.Channel;

/// <summary>
/// The helpdesk: members of a helpdesk group find people in the OUs the broker policy names, check a caller is who they say
/// (a code sent to their recovery email, their authenticator app, or their security questions) and then reset their
/// password, unlock them or clear their security questions or authenticator app. Every operation except the two link ones
/// takes the helpdesk user's <see cref="SessionRequest"/>; the broker checks the helpdesk group and acts as that user, so
/// Active Directory's own permissions (its delegation) decide, and the policy only narrows them.
/// </summary>
public static class HelpdeskOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="HelpdeskCapabilities"/>. Never fails for people outside the helpdesk; it says so instead.</summary>
    public const string Capabilities = "helpdesk.capabilities";

    /// <summary><see cref="HelpdeskSearchRequest"/> → <see cref="HelpdeskSearchResult"/>.</summary>
    public const string Search = "helpdesk.users.search";

    /// <summary><see cref="HelpdeskUserRequest"/> → <see cref="HelpdeskUserCard"/>.</summary>
    public const string Get = "helpdesk.users.get";

    /// <summary><see cref="HelpdeskUserRequest"/> → <see cref="HelpdeskCodeSent"/>: emails a code to the user's recovery address for the caller to read back.</summary>
    public const string SendCode = "helpdesk.verify.sendCode";

    /// <summary><see cref="HelpdeskCodeRequest"/> → <see cref="HelpdeskUserCard"/>: checks the code the caller read back.</summary>
    public const string CheckCode = "helpdesk.verify.code";

    /// <summary><see cref="HelpdeskCodeRequest"/> → <see cref="HelpdeskUserCard"/>: checks a code from the caller's authenticator app.</summary>
    public const string CheckAuthenticator = "helpdesk.verify.authenticator";

    /// <summary><see cref="HelpdeskUserRequest"/> → <see cref="HelpdeskQuestions"/>: the questions to ask the caller (never the answers).</summary>
    public const string Questions = "helpdesk.verify.questions";

    /// <summary><see cref="HelpdeskAnswersRequest"/> → <see cref="HelpdeskUserCard"/>: checks the answers the caller gave.</summary>
    public const string CheckAnswers = "helpdesk.verify.answers";

    /// <summary><see cref="HelpdeskResetRequest"/> → <see cref="HelpdeskResetResult"/>. Needs a recent sign-in and a verified caller.</summary>
    public const string ResetPassword = "helpdesk.users.resetPassword";

    /// <summary><see cref="HelpdeskUserRequest"/> → <see cref="HelpdeskUserCard"/>. Needs a verified caller.</summary>
    public const string Unlock = "helpdesk.users.unlock";

    /// <summary><see cref="HelpdeskUserRequest"/> → <see cref="HelpdeskUserCard"/>. Needs a recent sign-in and a verified caller.</summary>
    public const string ClearQuestions = "helpdesk.users.clearQuestions";

    /// <summary><see cref="HelpdeskUserRequest"/> → <see cref="HelpdeskUserCard"/>. Needs a recent sign-in and a verified caller.</summary>
    public const string ResetAuthenticator = "helpdesk.users.resetAuthenticator";

    /// <summary><see cref="HelpdeskUserRequest"/> → <see cref="HelpdeskUserCard"/>: removes all their passkeys. Needs a recent sign-in and a verified caller.</summary>
    public const string RemovePasskeys = "helpdesk.users.removePasskeys";

    /// <summary>
    /// <see cref="HelpdeskUserRequest"/> → <see cref="HelpdeskPasswordRules"/>: the rules a new password for this user must meet
    /// (their fine-grained password policy's or the domain's, and SHIP's), for the typed password's checklist.
    /// </summary>
    public const string PasswordRules = "helpdesk.users.passwordRules";

    /// <summary>
    /// <see cref="HelpdeskLinkRequest"/> → <see cref="HelpdeskLinkInfo"/>. Anonymous: whether a "set your password" link from
    /// the helpdesk still works. Every link that doesn't gets the same answer.
    /// </summary>
    public const string LinkCheck = "helpdesk.link.check";

    /// <summary><see cref="HelpdeskLinkResetRequest"/> → <see cref="HelpdeskLinkResetResult"/>. Anonymous: sets the new password the link allows.</summary>
    public const string LinkReset = "helpdesk.link.reset";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to the helpdesk. Generic ones come from <see cref="BrokerErrorCodes"/>.</summary>
public static class HelpdeskErrorCodes
{
    /// <summary>The helpdesk is turned off in the broker policy (or, in direct LDAP mode, not allowed there).</summary>
    public const string Disabled = "helpdesk_disabled";

    /// <summary>The signed-in user isn't in a helpdesk group.</summary>
    public const string NotHelpdesk = "helpdesk_not_allowed";

    /// <summary>No such user, it's outside the helpdesk's OUs, or the helpdesk user can't see it.</summary>
    public const string NotFound = "helpdesk_not_found";

    /// <summary>The helpdesk never changes this account (protected, an admin, a helpdesk member, built in, or their own).</summary>
    public const string Protected = "helpdesk_protected";

    /// <summary>The broker policy doesn't let the helpdesk do that.</summary>
    public const string ActionOff = "helpdesk_action_off";

    /// <summary>The caller has to be checked first (or the check has expired). The message says how.</summary>
    public const string VerificationRequired = "helpdesk_verification_required";

    /// <summary>That way of checking the caller can't be used for this user (turned off, or not set up). The message says why.</summary>
    public const string MethodUnavailable = "helpdesk_method_unavailable";

    /// <summary>The code the caller read back, or gave from their app, didn't work.</summary>
    public const string WrongCode = "helpdesk_wrong_code";

    /// <summary>The caller's answers didn't work.</summary>
    public const string WrongAnswers = "helpdesk_wrong_answers";

    /// <summary>A "set your password" link that's unknown, expired, used, or no longer allowed. Always the same answer.</summary>
    public const string LinkInvalid = "helpdesk_link_invalid";
}

/// <summary>What a helpdesk member can be asked to do for a caller.</summary>
public enum HelpdeskAction
{
    ResetPassword,
    Unlock,
    ClearQuestions,
    ResetAuthenticator,

    /// <summary>Remove all the user's passkeys, with passkeys on or off. Allowed and checked as <see cref="ResetAuthenticator"/> is.</summary>
    RemovePasskeys,
}

/// <summary>How the helpdesk checked a caller is who they say.</summary>
public enum HelpdeskVerificationMethod
{
    /// <summary>A code the broker emailed to the user's recovery address, read back by the caller.</summary>
    EmailCode,

    /// <summary>A current code from the user's authenticator app.</summary>
    Authenticator,

    /// <summary>The user's security questions, answered by the caller.</summary>
    SecurityQuestions,

    /// <summary>Reserved: the user's manager approves the request. Not offered yet.</summary>
    ManagerApproval,
}

/// <summary>How a password reset by the helpdesk reaches the user.</summary>
public enum HelpdeskResetMode
{
    /// <summary>The user gets a one-time "set your password" link at their recovery email and chooses it themselves. Preferred.</summary>
    Link,

    /// <summary>The broker generates a random password, shown to the helpdesk once.</summary>
    Generated,

    /// <summary>The helpdesk types the new password.</summary>
    Typed,

    /// <summary>A one-time link shown to the helpdesk, to hand over as a QR code or otherwise, when the user has no way to get mail.</summary>
    Shown,
}

/// <summary>What the signed-in user may do in the helpdesk. The broker still checks every call.</summary>
/// <param name="Enabled">False when the helpdesk is turned off (or not allowed in direct LDAP mode).</param>
/// <param name="RecentSignInUntil">Until when this session counts as a recent sign-in for the actions that need one.</param>
/// <param name="OutsideAllowedNetworks">On the helpdesk, but this connection is outside <c>Admin:AllowedNetworks</c>, so the helpdesk is refused here.</param>
public sealed record HelpdeskCapabilities(bool IsHelpdesk, bool Enabled, DateTimeOffset? RecentSignInUntil, bool OutsideAllowedNetworks = false);

/// <summary>Payload of <see cref="HelpdeskOperations.Search"/>.</summary>
public sealed record HelpdeskSearchRequest(SessionRequest Session, string? Query)
{
    public const int MaxQueryLength = 128;
}

/// <param name="Truncated">More people match than are shown; typing more narrows it down.</param>
public sealed record HelpdeskSearchResult(IReadOnlyList<HelpdeskUserSummary> Users, bool Truncated);

/// <summary>A user as the helpdesk sees them in a list. <see cref="Id"/> (the objectGUID) names them in later requests.</summary>
/// <param name="Mail">The email, only when <c>Helpdesk:ProfileFields</c> lets the helpdesk see it; null otherwise.</param>
/// <param name="Location">The OU path, the way ADUC shows it (example.test/Staff).</param>
public sealed record HelpdeskUserSummary(Guid Id, string DisplayName, string SamAccountName, string? Mail, string Location, bool Enabled, bool LockedOut);

/// <summary>Payload of the operations about one user.</summary>
/// <param name="Target">The user's objectGUID, as returned in an earlier result.</param>
public sealed record HelpdeskUserRequest(SessionRequest Session, string Target);

/// <summary>Payload of <see cref="HelpdeskOperations.CheckCode"/> and <see cref="HelpdeskOperations.CheckAuthenticator"/>.</summary>
public sealed record HelpdeskCodeRequest(SessionRequest Session, string Target, string Code)
{
    public override string ToString() => $"{nameof(HelpdeskCodeRequest)} {{ Target = {Target} }}";
}

public sealed record HelpdeskAnswer(string Question, string Answer)
{
    public override string ToString() => $"{nameof(HelpdeskAnswer)} {{ Question = {Question} }}";
}

/// <summary>Payload of <see cref="HelpdeskOperations.CheckAnswers"/>: what the caller answered, as the helpdesk typed it.</summary>
public sealed record HelpdeskAnswersRequest(SessionRequest Session, string Target, IReadOnlyList<HelpdeskAnswer> Answers)
{
    public const int MaxAnswers = 10;
    public const int MaxLength = 1000;

    public override string ToString() => $"{nameof(HelpdeskAnswersRequest)} {{ Target = {Target}, Answers = {Answers?.Count ?? 0} }}";
}

/// <param name="Address">The recovery email, partly hidden (j***@example.com).</param>
public sealed record HelpdeskCodeSent(string Address, int CodeLength, TimeSpan Lifetime);

/// <summary>The questions to ask the caller. The answers never leave the broker.</summary>
public sealed record HelpdeskQuestions(IReadOnlyList<string> Questions);

/// <summary>One profile field the policy lets the helpdesk see.</summary>
public sealed record HelpdeskField(string Label, string Value);

/// <summary>A way of checking the caller, for this user.</summary>
/// <param name="Available">Whether it can be used for this user now.</param>
/// <param name="Detail">The partly hidden recovery email, or why it can't be used.</param>
public sealed record HelpdeskMethodState(HelpdeskVerificationMethod Method, bool Available, string? Detail);

/// <summary>A check of the caller that passed, for this helpdesk user and this user only, until <see cref="ExpiresAt"/>.</summary>
public sealed record HelpdeskVerification(HelpdeskVerificationMethod Method, DateTimeOffset VerifiedAt, DateTimeOffset ExpiresAt);

/// <summary>An action on the card.</summary>
/// <param name="Allowed">The broker policy allows it.</param>
/// <param name="AcceptedMethods">Ways of checking the caller that count for it; empty when it needs no check.</param>
/// <param name="Verified">The caller was checked in one of those ways and it hasn't expired.</param>
/// <param name="NeedsRecentSignIn">It needs a recent sign-in of the helpdesk user.</param>
public sealed record HelpdeskActionState(
    HelpdeskAction Action, bool Allowed, IReadOnlyList<HelpdeskVerificationMethod> AcceptedMethods, bool Verified, bool NeedsRecentSignIn);

/// <summary>How a password reset can reach this user.</summary>
/// <param name="Link">A "set your password" link to <paramref name="LinkAddress"/> is possible.</param>
/// <param name="LinkAddress">The recovery email the link would go to, partly hidden.</param>
/// <param name="MustChangeRequired">A generated or typed password always has to be changed at next sign-in.</param>
public sealed record HelpdeskResetOptions(bool Link, string? LinkAddress, TimeSpan LinkLifetime, bool Generated, bool Typed, bool MustChangeRequired, bool Shown = false);

/// <summary>A user as the helpdesk sees them: limited profile fields, account status, ways to check the caller, and actions.</summary>
/// <param name="Refusal">Why the helpdesk can't do anything for this account (for example it's protected); null when it can.</param>
/// <param name="SecurityQuestionsSet">Whether the user has security answers; null when security questions are off.</param>
/// <param name="AuthenticatorSet">Whether the user has an authenticator app; null when authenticator apps are off.</param>
/// <param name="RecoveryEmailSet">Whether the user has a recovery email on file.</param>
/// <param name="PasskeyCount">How many passkeys the user has (with passkeys on or off), -1 when they can't be read; null when not read.</param>
public sealed record HelpdeskUserCard(
    HelpdeskUserSummary Summary,
    IReadOnlyList<HelpdeskField> Fields,
    DateTimeOffset? PasswordLastSet,
    DateTimeOffset? PasswordExpires,
    bool PasswordNeverExpires,
    bool PasswordMustChange,
    DateTimeOffset? LockedOutSince,
    bool? SecurityQuestionsSet,
    bool? AuthenticatorSet,
    bool RecoveryEmailSet,
    string? Refusal,
    IReadOnlyList<HelpdeskMethodState> Methods,
    IReadOnlyList<HelpdeskVerification> Verified,
    IReadOnlyList<HelpdeskActionState> Actions,
    HelpdeskResetOptions? Reset,
    int? PasskeyCount = null);

/// <summary>Payload of <see cref="HelpdeskOperations.ResetPassword"/>.</summary>
/// <param name="NewPassword">Only for <see cref="HelpdeskResetMode.Typed"/>; must be null otherwise.</param>
/// <param name="MustChangeAtNextSignIn">For a generated or typed password. Ignored for a link (the user chooses their own).</param>
/// <param name="Unlock">Also clear a lockout (needs the unlock action too). Ignored for a link, which unlocks when it's used.</param>
public sealed record HelpdeskResetRequest(SessionRequest Session, string Target, HelpdeskResetMode Mode, string? NewPassword, bool MustChangeAtNextSignIn, bool Unlock)
{
    public override string ToString() =>
        $"{nameof(HelpdeskResetRequest)} {{ Target = {Target}, Mode = {Mode}, MustChangeAtNextSignIn = {MustChangeAtNextSignIn}, Unlock = {Unlock} }}";
}

/// <summary>Payload of <see cref="HelpdeskOperations.PasswordRules"/>.</summary>
/// <param name="FineGrained">The rules are the user's fine-grained password policy's (never named), not the domain's.</param>
public sealed record HelpdeskPasswordRules(PasswordPolicy Policy, bool FineGrained);

/// <summary>What a reset did.</summary>
/// <param name="Password">The generated password, to tell the caller; shown once. Null for the other modes.</param>
/// <param name="LinkSentTo">Where the link went, partly hidden; null for the other modes.</param>
/// <param name="PartiallyApplied">The password was set, but "must change" or the unlock wasn't. Check the account.</param>
/// <param name="Sid">The account's SID, so the portal ends its sessions even under an earlier name; null from an older broker.</param>
public sealed record HelpdeskResetResult(HelpdeskUserCard User, string? Password, string? LinkSentTo, DateTimeOffset? LinkExpiresAt, bool PartiallyApplied, string? Sid = null, string? Link = null)
{
    public override string ToString() =>
        $"{nameof(HelpdeskResetResult)} {{ User = {User.Summary.SamAccountName}, LinkSentTo = {LinkSentTo}, PartiallyApplied = {PartiallyApplied} }}";
}

/// <summary>Payload of <see cref="HelpdeskOperations.LinkCheck"/>.</summary>
public sealed record HelpdeskLinkRequest(string Token)
{
    public const int MaxTokenLength = 128;

    public override string ToString() => nameof(HelpdeskLinkRequest);
}

/// <summary>Who a working link is for, so the page can greet them and check the new password against their names.</summary>
/// <param name="Policy">
/// The rules their new password must meet: their fine-grained password policy's (never named) or the domain's, and SHIP's.
/// Null when they couldn't be read (<paramref name="RulesUnavailable"/>) or from an older broker that doesn't send them.
/// </param>
/// <param name="RulesUnavailable">The rules couldn't be read just now; checking the link again asks for them again.</param>
public sealed record HelpdeskLinkInfo(string SamAccountName, string DisplayName, DateTimeOffset ExpiresAt, PasswordPolicy? Policy = null, bool RulesUnavailable = false);

/// <summary>Payload of <see cref="HelpdeskOperations.LinkReset"/>.</summary>
public sealed record HelpdeskLinkResetRequest(string Token, string NewPassword)
{
    public override string ToString() => nameof(HelpdeskLinkResetRequest);
}

/// <summary>What setting a password with a link did.</summary>
/// <param name="Sid">The account's SID, so the portal ends its sessions even under an earlier name; null from an older broker.</param>
/// <param name="StillLockedOut">The password was set, but the account is still locked out (unlocking it wasn't allowed, or didn't work).</param>
public sealed record HelpdeskLinkResetResult(string SamAccountName, string? Sid = null, bool StillLockedOut = false, bool SetUpAuthenticator = false);
