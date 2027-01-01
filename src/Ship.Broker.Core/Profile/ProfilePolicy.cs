using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Settings;
using Ship.Channel;

using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Profile;

/// <summary>
/// The <c>Profile</c> section of the broker policy (<c>policy.json</c> on the DC): what signed-in users may change on their
/// own entry.
/// </summary>
/// <example>
/// <code>
/// "Profile": {
///   "EditableAttributes": [ "otherMailbox", "mobile" ],
///   "VerifyRecoveryEmail": "Required",
///   "NotifyPreviousRecoveryEmail": true,
///   "PhotoEnabled": true,
///   "BrokerWritableAttributes": [ "otherMailbox", "mobile", "jpegPhoto", "thumbnailPhoto" ]
/// }
/// </code>
/// </example>
[SettingsSection("Profile editing", Description = "What signed-in users may change on their own account.", Order = 50)]
public sealed class ProfilePolicy : IEveryTimeAge
{
    public const string SectionName = "Profile";

    /// <summary>
    /// Attributes users may edit. Only attributes SHIP knows how to validate (see <c>ProfileFields</c>) can be edited;
    /// other names are ignored. An empty list turns field editing off. Default: <c>otherMailbox</c> and <c>mobile</c>.
    /// </summary>
    [Display(Name = "Details users may edit", Description = "SHIP knows how to check otherMailbox (recovery email) and mobile; other names are ignored. Leave it empty to turn editing off.", Order = 10)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(50)]
    public IReadOnlyList<string> EditableAttributes { get; set; } = [ProfileAttributes.RecoveryEmail, ProfileAttributes.Mobile];

    /// <summary>
    /// Whether a new recovery email (<c>otherMailbox</c>) is saved only after a code emailed to it comes back. Needs mail.
    /// Removing the address never needs a code. Default: <c>Off</c>.
    /// </summary>
    [Display(Name = "Confirm a new recovery email", Description = "Emails a code to the new address and saves it only once the code is entered in My profile. Needs mail, set up under Mail.", Order = 12)]
    public VerificationMode VerifyRecoveryEmail { get; set; } = VerificationMode.Off;

    /// <summary>Emails the previous recovery address when a user changes or removes it in My profile. Needs mail. Default: on.</summary>
    [Display(Name = "Tell the old recovery email about a change", Description = "So the owner notices if someone else changed it. Needs mail.", Order = 14)]
    public bool NotifyPreviousRecoveryEmail { get; set; } = true;

    /// <summary>
    /// Changing or removing the recovery email or mobile number needs a sign-in at most this old, so an old session can't
    /// change where the owner is reached. Default: 15 minutes.
    /// </summary>
    [Display(Name = "Recent sign-in needed to change recovery details", Description = "Changing or removing the recovery email or mobile number needs a confirm at most this old. Only matters while its group is set to Every time, and only below 5 minutes: a confirm then counts for one action, or for 5 minutes if unused, whichever is shorter.", Order = 16)]
    [Range(typeof(TimeSpan), "00:01:00", "1.00:00:00")]
    public TimeSpan SaveMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    TimeSpan IEveryTimeAge.EveryTimeAge { get => SaveMaxSignInAge; set => SaveMaxSignInAge = value; }

    /// <summary>Lets users set and remove their own photo (jpegPhoto and thumbnailPhoto). Default: on.</summary>
    [Display(Name = "Let users change their photo", Description = "Sets jpegPhoto, plus a 96 by 96 thumbnailPhoto.", Order = 20)]
    public bool PhotoEnabled { get; set; } = true;

    /// <summary>
    /// The only attributes the broker writes with its own rights when the user's own rights aren't enough. An empty list
    /// means every change is made with the user's rights only. Default: <c>otherMailbox</c>, <c>mobile</c>,
    /// <c>jpegPhoto</c> and <c>thumbnailPhoto</c>.
    /// </summary>
    [Display(Name = "Attributes the broker may write", Description = "Written with the broker's own rights when Active Directory doesn't let users write them, and only on their own account. Leave it empty so users can only change what Active Directory already lets them.", Order = 30)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(50)]
    public IReadOnlyList<string> BrokerWritableAttributes { get; set; } =
        [ProfileAttributes.RecoveryEmail, ProfileAttributes.Mobile, ProfileAttributes.Photo, ProfileAttributes.Thumbnail];

    public IReadOnlySet<string> Editable => ToSet(EditableAttributes);

    public IReadOnlySet<string> BrokerWritable => ToSet(BrokerWritableAttributes);

    private static HashSet<string> ToSet(IEnumerable<string> names) =>
        new(names.Where(name => !string.IsNullOrWhiteSpace(name)).Select(name => name.Trim()), StringComparer.OrdinalIgnoreCase);
}
