using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// The <c>Recovery</c> section of the broker policy (<c>policy.json</c> on the DC): whether users may reset a forgotten
/// password, which users, and how they prove who they are. <see cref="Profiles"/> are tried in order and the first that
/// matches is used; everyone else follows the settings at the top level (by default: a code sent to the recovery email,
/// and never for protected accounts).
/// </summary>
/// <example>
/// <code>
/// "Recovery": {
///   "Enabled": true,
///   "AllowedOus": [ "OU=People,DC=example,DC=com" ],
///   "EmailCode": "Required",
///   "SecurityQuestions": "Optional",
///   "UnlockOnReset": true,
///   "NotifyOnReset": true,
///   "Profiles": [
///     { "Name": "Administrators", "Groups": [ "Domain Admins" ], "AllowProtectedAccounts": true,
///       "EmailCode": "Required", "SecurityQuestions": "Required", "CorrectAnswersRequired": 2 }
///   ]
/// }
/// </code>
/// </example>
[SettingsSection("Forgotten passwords", Description = "Who may reset a forgotten password, and how they prove who they are.", Order = 40)]
public sealed class RecoveryPolicy : IValidatableObject
{
    public const string SectionName = "Recovery";

    public const string DefaultProfileName = "Everyone else";

    /// <summary>Turns password recovery on. Email codes also need mail. Default: off.</summary>
    [Display(Name = "Let users reset forgotten passwords", Description = "Email codes also need mail, set up under Mail.", GroupName = "General", Order = 1)]
    public bool Enabled { get; set; }

    /// <summary>
    /// "Forgot your username?" on the sign-in page: emails the username to the recovery email, when exactly one account that
    /// may reset its password with an emailed code has it. Needs <see cref="Enabled"/> and mail. Default: on.
    /// </summary>
    [Display(Name = "Email forgotten usernames", Description = "\"Forgot your username?\" sends the username to the recovery email, for accounts that may reset their password with an emailed code. Needs mail.", GroupName = "General", Order = 3)]
    public bool UsernameReminders { get; set; } = true;

    /// <summary>
    /// Distinguished names of the OUs whose users may reset a forgotten password, sub-OUs included. Applies to every
    /// profile. Default: empty, which means the whole domain.
    /// </summary>
    [Display(Name = "Users in these OUs", Description = "Sub-OUs included. Leave it empty for the whole domain. Applies to every profile.", GroupName = "General", Order = 2)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(100)]
    public IReadOnlyList<string> AllowedOus { get; set; } = [];

    /// <summary>Recovery profiles, tried in order; the first that matches an account is used. Default: none.</summary>
    [Display(Name = "Recovery profiles", Description = "Tried in order; the first that matches an account is used. Everyone else uses the settings under \"Everyone else\". Protected accounts, such as members of Domain Admins, only ever use a profile that names them and allows it.", GroupName = "Profiles", Order = 10)]
    [MaxLength(50)]
    public IReadOnlyList<RecoveryProfile> Profiles { get; set; } = [];

    /// <summary>For accounts no profile matches: a code emailed to the recovery address. Default: required.</summary>
    [Display(Name = "Code by email", Description = "Goes to the recovery email. Changing that in My profile needs a recent sign-in (Profile editing settings).", GroupName = DefaultProfileName, Order = 20)]
    public RecoveryMethodUse EmailCode { get; set; } = RecoveryMethodUse.Required;

    /// <summary>For accounts no profile matches: a code sent to the user's confirmed push channel. Default: off.</summary>
    [Display(Name = "Code by push notification", Description = "Needs a push channel turned on (Push channels settings).", GroupName = DefaultProfileName, Order = 21)]
    public RecoveryMethodUse PushCode { get; set; } = RecoveryMethodUse.Off;

    /// <summary>For accounts no profile matches: security questions. Default: off.</summary>
    [Display(Name = "Security questions", GroupName = DefaultProfileName, Order = 22)]
    public RecoveryMethodUse SecurityQuestions { get; set; } = RecoveryMethodUse.Off;

    /// <summary>For accounts no profile matches: a code from an authenticator app. Default: off.</summary>
    [Display(Name = "Code from an authenticator app", GroupName = DefaultProfileName, Order = 23)]
    public RecoveryMethodUse Authenticator { get; set; } = RecoveryMethodUse.Off;

    /// <summary>For accounts no profile matches: optional methods needed on top of the required ones. Default: 0.</summary>
    [Display(Name = "Optional methods needed", GroupName = DefaultProfileName, Order = 24)]
    [Range(0, 4)]
    public int MinimumOptionalMethods { get; set; }

    /// <summary>For accounts no profile matches: right answers needed out of the questions asked. Default: 2.</summary>
    [Display(Name = "Right answers needed", GroupName = DefaultProfileName, Order = 25)]
    [Range(1, 10)]
    public int CorrectAnswersRequired { get; set; } = 2;

    /// <summary>For accounts no profile matches: reset the password, only unlock, or either. Default: either.</summary>
    [Display(Name = "What they can do", Description = "\"Just unlock\" clears a lockout and keeps the password. With the choice of both, it's offered while \"Unlock the account on reset\" is on.", GroupName = DefaultProfileName, Order = 25)]
    public RecoveryAllows Allows { get; set; } = RecoveryAllows.PasswordOrUnlock;

    /// <summary>For accounts no profile matches: clears a lockout when the password is reset. Default: on.</summary>
    [Display(Name = "Unlock the account on reset", Description = "Clears a lockout when the password is reset.", GroupName = DefaultProfileName, Order = 26)]
    public bool UnlockOnReset { get; set; } = true;

    /// <summary>For accounts no profile matches: emails the recovery address after a reset. Default: on.</summary>
    [Display(Name = "Tell the user after a reset or unlock", Description = "So they notice one they didn't make.", GroupName = DefaultProfileName, Order = 27)]
    public bool NotifyOnReset { get; set; } = true;

    /// <summary>For accounts no profile matches: ask them to set up recovery after signing in. Default: off.</summary>
    [Display(Name = "Ask people to set this up when they sign in", Description = "After signing in, people who couldn't recover their password are asked to set up what's missing.", GroupName = DefaultProfileName, Order = 28)]
    public bool RequireSetup { get; set; }

    /// <summary>For accounts no profile matches: how many sign-ins may put the set-up off. Default: 3.</summary>
    [Display(Name = "Times they can skip it", Description = "After that, they set it up before going on. 0 means they can't skip.", GroupName = DefaultProfileName, Order = 29)]
    [Range(0, 20)]
    public int SetupSkips { get; set; } = 3;

    /// <summary>For accounts no profile matches: ask once a year whether what's set up is still right. Default: on.</summary>
    [Display(Name = "Ask once a year if it's still right", Description = "Only used while set-up at sign-in is on.", GroupName = DefaultProfileName, Order = 30)]
    public bool ReconfirmSetupYearly { get; set; } = true;

    /// <summary>The profile for accounts no other profile matches. It never applies to protected accounts.</summary>
    public RecoveryProfile DefaultProfile => new()
    {
        Name = DefaultProfileName,
        EmailCode = EmailCode,
        PushCode = PushCode,
        SecurityQuestions = SecurityQuestions,
        Authenticator = Authenticator,
        MinimumOptionalMethods = MinimumOptionalMethods,
        CorrectAnswersRequired = CorrectAnswersRequired,
        Allows = Allows,
        UnlockOnReset = UnlockOnReset,
        NotifyOnReset = NotifyOnReset,
        RequireSetup = RequireSetup,
        SetupSkips = SetupSkips,
        ReconfirmSetupYearly = ReconfirmSetupYearly,
    };

    /// <summary>Every profile, the default one last.</summary>
    public IEnumerable<RecoveryProfile> AllProfiles => Profiles.Where(profile => profile is not null).Append(DefaultProfile);

    /// <summary>The rule between the default profile's settings: no more optional methods asked for than are turned on.</summary>
    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (RecoveryProfile.OptionalMethodsProblem(EmailCode, SecurityQuestions, Authenticator, MinimumOptionalMethods, PushCode) is { } problem)
        {
            yield return problem;
        }
    }
}
