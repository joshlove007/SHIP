using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// One recovery profile: which accounts it applies to, and how they prove who they are before resetting a forgotten
/// password. Profiles are tried in order and the first that matches is used; everyone else gets the policy's own
/// settings (<see cref="RecoveryPolicy.DefaultProfile"/>).
/// </summary>
/// <example>
/// <code>
/// { "Name": "Administrators", "Groups": [ "Domain Admins" ], "AllowProtectedAccounts": true,
///   "EmailCode": "Required", "SecurityQuestions": "Required", "CorrectAnswersRequired": 2 }
/// </code>
/// </example>
public sealed class RecoveryProfile : IValidatableObject
{
    /// <summary>A name for the event log and the Settings area. Default: "Profile".</summary>
    [Display(Name = "Name", GroupName = "Who", Order = 1)]
    [Required]
    [MaxLength(64)]
    public string Name { get; set; } = "Profile";

    /// <summary>
    /// Groups (sAMAccountName or distinguished name) whose members use this profile; nested membership counts. When OUs
    /// are listed too, an account must match both. Default: none.
    /// </summary>
    [Display(Name = "Groups", Description = "Members of any of these groups, directly or through nested groups.", GroupName = "Who", Order = 2)]
    [SettingEditor(SettingEditor.Group)]
    public IReadOnlyList<string> Groups { get; set; } = [];

    /// <summary>Distinguished names of OUs whose users use this profile, sub-OUs included. Default: none.</summary>
    [Display(Name = "OUs", Description = "Users in any of these OUs or their sub-OUs.", GroupName = "Who", Order = 3)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    public IReadOnlyList<string> Ous { get; set; } = [];

    /// <summary>
    /// Lets protected accounts (adminCount=1, members of groups like Domain Admins) that match this profile's groups or OUs
    /// recover their password with its methods. A profile without groups or OUs never applies to them. Default: off.
    /// </summary>
    [Display(Name = "Allow protected accounts", Description = "Lets administrators matched by the groups or OUs above recover with this profile. Require strong methods.", GroupName = "Who", Order = 4)]
    public bool AllowProtectedAccounts { get; set; }

    /// <summary>A code emailed to the recovery address. Default: required.</summary>
    [Display(Name = "Code by email", GroupName = "How", Order = 10)]
    public RecoveryMethodUse EmailCode { get; set; } = RecoveryMethodUse.Required;

    /// <summary>A code sent to the push channel the user confirmed in My profile (ntfy, Gotify, Pushover, Telegram, Signal). Default: off.</summary>
    [Display(Name = "Code by push notification", Description = "Sent to the push channel the user confirmed in My profile. Needs a channel turned on (Push channels settings).", GroupName = "How", Order = 11)]
    public RecoveryMethodUse PushCode { get; set; } = RecoveryMethodUse.Off;

    /// <summary>Security questions. Default: off.</summary>
    [Display(Name = "Security questions", GroupName = "How", Order = 12)]
    public RecoveryMethodUse SecurityQuestions { get; set; } = RecoveryMethodUse.Off;

    /// <summary>A code from the authenticator app the user set up (or one of its recovery codes). Default: off.</summary>
    [Display(Name = "Code from an authenticator app", Description = "Needs authenticator apps turned on (Authenticator app settings).", GroupName = "How", Order = 13)]
    public RecoveryMethodUse Authenticator { get; set; } = RecoveryMethodUse.Off;

    /// <summary>
    /// How many optional methods are needed on top of the required ones. With no required method at least one is always
    /// needed. Default: 0.
    /// </summary>
    [Display(Name = "Optional methods needed", GroupName = "How", Order = 14)]
    [Range(0, 4)]
    public int MinimumOptionalMethods { get; set; }

    /// <summary>How many of the questions asked must be answered right. Default: 2.</summary>
    [Display(Name = "Right answers needed", Description = "Out of the questions asked during recovery (see Security questions).", GroupName = "How", Order = 15)]
    [Range(1, 10)]
    public int CorrectAnswersRequired { get; set; } = 2;

    /// <summary>Reset the password, only unlock, or either. Default: either.</summary>
    [Display(Name = "What they can do", Description = "\"Just unlock\" clears a lockout and keeps the password. With the choice of both, it's offered while \"Unlock the account on reset\" is on.", GroupName = "After the reset", Order = 19)]
    public RecoveryAllows Allows { get; set; } = RecoveryAllows.PasswordOrUnlock;

    /// <summary>Clears a lockout when the password is reset. Default: on.</summary>
    [Display(Name = "Unlock the account on reset", Description = "Clears a lockout when the password is reset.", GroupName = "After the reset", Order = 20)]
    public bool UnlockOnReset { get; set; } = true;

    /// <summary>Emails the recovery address after a reset, so the owner notices a reset they didn't make. Default: on.</summary>
    [Display(Name = "Tell the user after a reset or unlock", Description = "So they notice one they didn't make.", GroupName = "After the reset", Order = 21)]
    public bool NotifyOnReset { get; set; } = true;

    /// <summary>
    /// After signing in, asks the person to set up enough of this profile's methods, until a forgotten password could be
    /// reset with them. Default: off.
    /// </summary>
    [Display(Name = "Ask people to set this up when they sign in", Description = "After signing in, people who couldn't recover their password with this profile are asked to set up what's missing.", GroupName = "Set-up at sign-in", Order = 30)]
    public bool RequireSetup { get; set; }

    /// <summary>How many sign-ins may put the set-up off. Default: 3.</summary>
    [Display(Name = "Times they can skip it", Description = "After that, they set it up before going on. 0 means they can't skip.", GroupName = "Set-up at sign-in", Order = 31)]
    [Range(0, 20)]
    public int SetupSkips { get; set; } = 3;

    /// <summary>Asks once a year whether what's set up is still right. Default: on (only with <see cref="RequireSetup"/>).</summary>
    [Display(Name = "Ask once a year if it's still right", Description = "Phone numbers and addresses change. Only used while set-up at sign-in is on.", GroupName = "Set-up at sign-in", Order = 32)]
    public bool ReconfirmSetupYearly { get; set; } = true;

    /// <summary>True when it names groups or OUs (not just blank entries), which is what lets it apply to protected accounts.</summary>
    public bool IsExplicit => Groups.Any(group => !string.IsNullOrWhiteSpace(group)) || Ous.Any(ou => !string.IsNullOrWhiteSpace(ou));

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (EmailCode == RecoveryMethodUse.Off && SecurityQuestions == RecoveryMethodUse.Off && Authenticator == RecoveryMethodUse.Off && PushCode == RecoveryMethodUse.Off)
        {
            yield return new ValidationResult("Turn on at least one way to prove who you are.", [nameof(EmailCode), nameof(PushCode), nameof(SecurityQuestions), nameof(Authenticator)]);
        }

        if (AllowProtectedAccounts && !IsExplicit)
        {
            yield return new ValidationResult("Name the groups or OUs of the protected accounts this profile is for.", [nameof(AllowProtectedAccounts)]);
        }

        if (OptionalMethodsProblem(EmailCode, SecurityQuestions, Authenticator, MinimumOptionalMethods, PushCode) is { } problem)
        {
            yield return problem;
        }
    }

    /// <summary>
    /// Why <paramref name="minimum"/> optional methods can never be met with these settings (more than are set to Optional),
    /// or null. Every method off is a different problem (or, for everyone no profile matches, a way of turning recovery off).
    /// </summary>
    internal static ValidationResult? OptionalMethodsProblem(
        RecoveryMethodUse emailCode, RecoveryMethodUse securityQuestions, RecoveryMethodUse authenticator, int minimum, RecoveryMethodUse pushCode = RecoveryMethodUse.Off)
    {
        RecoveryMethodUse[] uses = [emailCode, securityQuestions, authenticator, pushCode];
        var optional = uses.Count(use => use == RecoveryMethodUse.Optional);
        var required = uses.Count(use => use == RecoveryMethodUse.Required);
        if (required + optional == 0 || minimum <= optional)
        {
            return null;
        }

        return new ValidationResult(
            optional == 0 ? "No method is set to Optional, so no optional methods can be asked for. Set this to 0." : $"Only {optional} method is set to Optional, so ask for at most {optional}.",
            [nameof(MinimumOptionalMethods)]);
    }

    /// <summary>How many right answers this profile needs when <paramref name="asked"/> questions are asked: at least one, at most all.</summary>
    public int CorrectAnswersNeeded(int asked) => Math.Clamp(CorrectAnswersRequired, 1, Math.Max(1, asked));

    /// <summary>Whether <paramref name="correctAnswers"/> right answers (with <paramref name="asked"/> asked now) are enough for this profile.</summary>
    public bool AnswersSuffice(int correctAnswers, int asked) => correctAnswers > 0 && correctAnswers >= CorrectAnswersNeeded(asked);

    /// <summary>Whether this profile lets recovery set a new password.</summary>
    public bool CanResetPassword => Allows != RecoveryAllows.UnlockOnly;

    /// <summary>Whether this profile lets recovery clear a lockout without a new password.</summary>
    public bool CanUnlockOnly => Allows == RecoveryAllows.UnlockOnly || (Allows == RecoveryAllows.PasswordOrUnlock && UnlockOnReset);

    /// <summary>What the account has to do next, given what it has proven and which methods it can use at all.</summary>
    public RecoveryStep Next(
        bool emailProven, bool questionsProven, bool emailPossible, bool questionsPossible, bool authenticatorProven = false, bool authenticatorPossible = false,
        bool pushProven = false, bool pushPossible = false)
    {
        var methods = new[]
        {
            (Step: RecoveryStep.Code, Use: EmailCode, Proven: emailProven, Possible: emailPossible),
            (Step: RecoveryStep.Push, Use: PushCode, Proven: pushProven, Possible: pushPossible),
            (Step: RecoveryStep.Questions, Use: SecurityQuestions, Proven: questionsProven, Possible: questionsPossible),
            (Step: RecoveryStep.Authenticator, Use: Authenticator, Proven: authenticatorProven, Possible: authenticatorPossible),
        };
        var required = methods.Where(method => method.Use == RecoveryMethodUse.Required).ToList();
        var optional = methods.Where(method => method.Use == RecoveryMethodUse.Optional).ToList();
        // Never lowered to what's available: asking for more optional methods than are turned on can't be met (the Settings
        // area refuses that, and a hand-written policy that does it lets nobody through rather than fewer proofs).
        var neededOptional = required.Count == 0 ? Math.Max(1, MinimumOptionalMethods) : MinimumOptionalMethods;
        if ((required.Count == 0 && optional.Count == 0) || neededOptional > optional.Count)
        {
            return RecoveryStep.Impossible;
        }

        if (required.FirstOrDefault(method => !method.Proven) is { Step: not RecoveryStep.Done } missing)
        {
            return missing.Possible ? missing.Step : RecoveryStep.Impossible;
        }

        var stillNeeded = neededOptional - optional.Count(method => method.Proven);
        if (stillNeeded <= 0)
        {
            return RecoveryStep.Done;
        }

        var open = optional.Where(method => !method.Proven && method.Possible).ToList();
        return open.Count >= stillNeeded ? open[0].Step : RecoveryStep.Impossible;
    }
}
