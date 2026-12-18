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
public sealed class RecoveryPolicy
{
    public const string SectionName = "Recovery";

    public const string DefaultProfileName = "Everyone else";

    /// <summary>Turns password recovery on. Email codes also need mail. Default: off.</summary>
    [Display(Name = "Password recovery", Description = "Lets users reset a forgotten password.", GroupName = "General", Order = 1)]
    public bool Enabled { get; set; }

    /// <summary>
    /// Distinguished names of the OUs whose users may reset a forgotten password, sub-OUs included. Applies to every
    /// profile. Default: empty, which means the whole domain.
    /// </summary>
    [Display(Name = "Allowed OUs", Description = "Only users in these OUs (and their sub-OUs) can use recovery at all. Empty means the whole domain.", GroupName = "General", Order = 2)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    public IReadOnlyList<string> AllowedOus { get; set; } = [];

    /// <summary>Recovery profiles, tried in order; the first that matches an account is used. Default: none.</summary>
    [Display(Name = "Recovery profiles", Description = "Tried in order; the first that matches is used. Everyone else uses the settings below.", GroupName = "Profiles", Order = 10)]
    [MaxLength(50)]
    public IReadOnlyList<RecoveryProfile> Profiles { get; set; } = [];

    /// <summary>For accounts no profile matches: a code emailed to the recovery address. Default: required.</summary>
    [Display(Name = "Code by email", GroupName = DefaultProfileName, Order = 20)]
    public RecoveryMethodUse EmailCode { get; set; } = RecoveryMethodUse.Required;

    /// <summary>For accounts no profile matches: security questions. Default: off.</summary>
    [Display(Name = "Security questions", GroupName = DefaultProfileName, Order = 21)]
    public RecoveryMethodUse SecurityQuestions { get; set; } = RecoveryMethodUse.Off;

    /// <summary>For accounts no profile matches: optional methods needed on top of the required ones. Default: 0.</summary>
    [Display(Name = "Optional methods needed", GroupName = DefaultProfileName, Order = 22)]
    [Range(0, 2)]
    public int MinimumOptionalMethods { get; set; }

    /// <summary>For accounts no profile matches: right answers needed out of the questions asked. Default: 2.</summary>
    [Display(Name = "Right answers needed", GroupName = DefaultProfileName, Order = 23)]
    [Range(1, 10)]
    public int CorrectAnswersRequired { get; set; } = 2;

    /// <summary>For accounts no profile matches: clears a lockout when the password is reset. Default: on.</summary>
    [Display(Name = "Unlock the account", GroupName = DefaultProfileName, Order = 24)]
    public bool UnlockOnReset { get; set; } = true;

    /// <summary>For accounts no profile matches: emails the recovery address after a reset. Default: on.</summary>
    [Display(Name = "Email a notice", GroupName = DefaultProfileName, Order = 25)]
    public bool NotifyOnReset { get; set; } = true;

    /// <summary>The profile for accounts no other profile matches. It never applies to protected accounts.</summary>
    public RecoveryProfile DefaultProfile => new()
    {
        Name = DefaultProfileName,
        EmailCode = EmailCode,
        SecurityQuestions = SecurityQuestions,
        MinimumOptionalMethods = MinimumOptionalMethods,
        CorrectAnswersRequired = CorrectAnswersRequired,
        UnlockOnReset = UnlockOnReset,
        NotifyOnReset = NotifyOnReset,
    };

    /// <summary>Every profile, the default one last.</summary>
    public IEnumerable<RecoveryProfile> AllProfiles => Profiles.Where(profile => profile is not null).Append(DefaultProfile);
}
