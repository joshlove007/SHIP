using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// The <c>Recovery</c> section of the broker policy (<c>policy.json</c> on the DC): whether users may reset a forgotten
/// password with a code sent to their recovery email, and which users.
/// </summary>
/// <example>
/// <code>
/// "Recovery": {
///   "Enabled": true,
///   "AllowedOus": [ "OU=People,DC=example,DC=com" ],
///   "UnlockOnReset": true,
///   "NotifyOnReset": true
/// }
/// </code>
/// </example>
[SettingsSection("Forgotten passwords", Description = "Let users reset a forgotten password with a code sent to their recovery email.", Order = 40)]
public sealed class RecoveryPolicy
{
    public const string SectionName = "Recovery";

    /// <summary>Turns password recovery on. It also needs mail. Default: off.</summary>
    [Display(Name = "Let users reset forgotten passwords", Description = "It also needs mail, set up under Mail.", Order = 10)]
    public bool Enabled { get; set; }

    /// <summary>
    /// Distinguished names of the OUs whose users may reset a forgotten password, sub-OUs included. Default: empty, which
    /// means the whole domain.
    /// </summary>
    [Display(Name = "Users in these OUs", Description = "Sub-OUs included. Leave it empty for the whole domain. Protected accounts, such as members of Domain Admins, can never use it.", Order = 20)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(100)]
    public IReadOnlyList<string> AllowedOus { get; set; } = [];

    /// <summary>Clears a lockout when the password is reset. Default: on.</summary>
    [Display(Name = "Unlock the account on reset", Description = "Clears a lockout when the password is reset.", Order = 30)]
    public bool UnlockOnReset { get; set; } = true;

    /// <summary>Emails the recovery address after a reset, so the owner notices a reset they didn't make. Default: on.</summary>
    [Display(Name = "Email the user after a reset", Description = "So they notice a reset they didn't make.", Order = 40)]
    public bool NotifyOnReset { get; set; } = true;
}
