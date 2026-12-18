namespace Ship.Channel;

/// <summary>
/// <see cref="BrokerResponse.ErrorCode"/> values for SHIP's own password rules (the <c>PasswordRules</c> section of the
/// broker policy), which apply on top of the domain's wherever a new password is chosen. Responses with
/// <see cref="NotAllowed"/> or <see cref="Warning"/> carry a <see cref="PasswordQualityReport"/> as their payload.
/// </summary>
public static class PasswordQualityErrorCodes
{
    /// <summary>The new password breaks one or more of the rules; the report says which.</summary>
    public const string NotAllowed = "password_not_allowed";

    /// <summary>
    /// Admin resets only, when the policy warns instead of refusing: the password breaks a rule. Sending the reset again with
    /// the reported codes in <see cref="AdminPasswordResetRequest.AcceptProblems"/> uses it anyway.
    /// </summary>
    public const string Warning = "password_quality_warning";

    /// <summary>The broker can't use its password rules (the section is broken), so it accepts no new password.</summary>
    public const string RulesUnavailable = "password_rules_unavailable";
}

/// <summary>The <see cref="PasswordProblem.Code"/> values, one per rule.</summary>
public static class PasswordProblemCodes
{
    public const string TooShort = "too_short";
    public const string AccountName = "account_name";
    public const string CharacterRun = "character_run";
    public const string TooWeak = "too_weak";
    public const string BannedWord = "banned_word";
    public const string SeasonAndYear = "season_and_year";
    public const string Breached = "breached";

    /// <summary>The breached-password check couldn't be done, and the policy refuses passwords it couldn't check.</summary>
    public const string BreachCheckUnavailable = "breach_check_unavailable";
}

/// <summary>One rule a new password breaks, with a sentence for the person choosing it. Never contains the password.</summary>
public sealed record PasswordProblem(string Code, string Message);

/// <summary>Why a new password wasn't accepted: the payload of <see cref="PasswordQualityErrorCodes.NotAllowed"/> and <see cref="PasswordQualityErrorCodes.Warning"/>.</summary>
public sealed record PasswordQualityReport(IReadOnlyList<PasswordProblem> Problems);

/// <summary>How the password rules apply to admin resets.</summary>
public enum PasswordRuleMode
{
    /// <summary>Admin resets only follow the domain's rules.</summary>
    Off,

    /// <summary>The admin is told what the password breaks and may use it anyway.</summary>
    Warn,

    /// <summary>Admin resets follow the rules like everyone else.</summary>
    Enforce,
}

/// <summary>
/// SHIP's own password rules as the portal shows them in the checklist. The banned words themselves aren't sent: the broker
/// checks them, and breached passwords, when the password is submitted.
/// </summary>
/// <param name="MinimumLength">At least this many characters; 0 when only the domain's minimum applies.</param>
/// <param name="MaxCharacterRun">The longest run of repeated or consecutive characters allowed (aaaa, 1234); 0 when off.</param>
/// <param name="MinimumStrength">The lowest strength score (0 to 4) allowed; 0 when off.</param>
/// <param name="RejectsAccountNames">Passwords may not contain the username or parts of the person's name, even written with look-alikes.</param>
/// <param name="RejectsSeasonsWithYears">Passwords may not contain a season or month with a year, such as Summer2025.</param>
/// <param name="ChecksBannedWords">Passwords may not contain any of the organization's banned words.</param>
/// <param name="ChecksBreaches">Passwords seen in known data breaches are refused.</param>
/// <param name="AdminResets">Whether admin resets follow the rules, are only warned, or neither.</param>
public sealed record PasswordQualityRules(
    int MinimumLength,
    int MaxCharacterRun,
    int MinimumStrength,
    bool RejectsAccountNames,
    bool RejectsSeasonsWithYears,
    bool ChecksBannedWords,
    bool ChecksBreaches,
    PasswordRuleMode AdminResets);
