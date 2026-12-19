using System.ComponentModel.DataAnnotations;
using System.Globalization;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// The <c>Notifications</c> section of the broker policy: emails telling people about security changes to their account
/// (each kind can be turned off), and reminders before their password expires. Notices about a password reset through
/// recovery, a reset by an admin, and a changed recovery email to the old address have their settings where those features
/// are (<c>Recovery:NotifyOnReset</c>, the reset dialog, <c>Profile:NotifyPreviousRecoveryEmail</c>). Everything here needs
/// mail.
/// </summary>
/// <example>
/// <code>
/// "Notifications": {
///   "PortalAddress": "https://passwords.example.com",
///   "SendTo": "RecoveryEmailOrMail",
///   "ContactText": "Call the help desk on 555-0100.",
///   "NewSignIn": true,
///   "RemindersEnabled": true,
///   "ReminderDays": [ "14", "7", "3", "1" ],
///   "ReminderTime": "08:00",
///   "ReminderOus": [ "OU=People,DC=example,DC=com" ]
/// }
/// </code>
/// </example>
[SettingsSection("Notifications", Description = "Emails that tell people about changes to their account, and reminders before their password expires. They need mail.", Order = 85)]
public sealed class NotificationsPolicy : IValidatableObject
{
    public const string SectionName = "Notifications";

    /// <summary>The largest number of days before expiry a reminder can be sent.</summary>
    public const int MaxReminderDays = 90;

    private const string OldReminderGroup = "Reminder email (old settings)";

    /// <summary>The subject obsolete reminder wording falls back to.</summary>
    public const string DefaultReminderSubject = "Your password expires {When}";

    /// <summary>The text obsolete reminder wording falls back to.</summary>
    public const string DefaultReminderText =
        "Hi {Name},\n\n" +
        "The password of your account {Account} expires {When} ({ExpiresOn}). Change it before then so you can keep signing in:\n\n" +
        "{ChangePasswordUrl}\n\n" +
        "If you've already changed it, you can ignore this email.\n";

    /// <summary>
    /// The address people use to reach SHIP, for the links in every email (the change password page, resetting a forgotten
    /// password, "Wasn't me" links and helpdesk set-password links). Needs https (http only for this computer). Default: none,
    /// so messages have no links and reminders can't be turned on.
    /// </summary>
    [Display(Name = "Portal address", Description = "The address people use to reach SHIP, for example https://passwords.example.com. Every email links to it, helpdesk set-password links too. Reminders need it.", GroupName = "General", Order = 1)]
    [MaxLength(200)]
    public string? PortalAddress { get; set; }

    /// <summary>Where notices and reminders go. Default: <see cref="NotificationRecipient.RecoveryEmail"/>.</summary>
    [Display(Name = "Send them to", Description = "Which of an account's addresses notices and reminders go to.", GroupName = "General", Order = 2)]
    public NotificationRecipient SendTo { get; set; } = NotificationRecipient.RecoveryEmail;

    /// <summary>Who to contact when a change wasn't expected, added to every security notice. Default: none.</summary>
    [Display(Name = "Who to contact", Description = "Added to every security notice for when a change wasn't expected, for example \"Call the help desk on 555-0100.\"", GroupName = "General", Order = 3)]
    [MaxLength(300)]
    [RegularExpression(@"^[^\p{Cc}]*$", ErrorMessage = "Use one line of text.")]
    public string? ContactText { get; set; }

    /// <summary>Tells people when their password was changed with their current password (signed in, or at sign-in when it expired). Default: on.</summary>
    [Display(Name = "Password changed", Description = "When someone changes their password with their current one. Resets through Forgot password and in the admin console have their own setting (Forgotten passwords, and the reset dialog); the helpdesk's are below.", GroupName = "Security notices", Order = 10)]
    public bool PasswordChanged { get; set; } = true;

    /// <summary>Tells people when their recovery email, mobile phone or push channel was changed in My profile. Default: on.</summary>
    [Display(Name = "Recovery email, mobile phone or push channel changed", Description = "Sent to the account's addresses, but not to a recovery email that was just set (the old one is told under My profile settings).", GroupName = "Security notices", Order = 11)]
    public bool ContactChanged { get; set; } = true;

    /// <summary>Tells people when an authenticator app was set up, removed or reset by an admin, or new recovery codes were made. Default: on.</summary>
    [Display(Name = "Authenticator app changed", Description = "Set up, removed, reset by an admin or the helpdesk, or new recovery codes made.", GroupName = "Security notices", Order = 12)]
    public bool AuthenticatorChanged { get; set; } = true;

    /// <summary>Tells people when their security questions were saved, or cleared by an admin or the helpdesk. Default: on.</summary>
    [Display(Name = "Security questions changed", Description = "Saved in My profile, or cleared by an admin or the helpdesk.", GroupName = "Security notices", Order = 13)]
    public bool SecurityQuestionsChanged { get; set; } = true;

    /// <summary>Tells people when an admin or the helpdesk unlocked their account. Default: on.</summary>
    [Display(Name = "Account unlocked by an admin or the helpdesk", GroupName = "Security notices", Order = 14)]
    public bool AccountUnlocked { get; set; } = true;

    /// <summary>
    /// Tells people when they signed in from a browser the portal hasn't seen them use before (it remembers browsers with a
    /// cookie). Default: off.
    /// </summary>
    [Display(Name = "Sign-in from a new browser", Description = "The portal remembers the browsers each person signed in with, in a cookie. Clearing cookies makes a browser new again.", GroupName = "Security notices", Order = 15)]
    public bool NewSignIn { get; set; }

    /// <summary>
    /// Tells people when the helpdesk reset their password, or they set one with a set-password link the helpdesk sent, naming
    /// the helpdesk user. Default: on.
    /// </summary>
    [Display(Name = "Password reset by the helpdesk", Description = "When the helpdesk resets someone's password, or they set one with a link the helpdesk sent.", GroupName = "Security notices", Order = 16)]
    public bool PasswordReset { get; set; } = true;

    /// <summary>Emails people before their password expires. Needs <see cref="PortalAddress"/> and <see cref="ReminderOus"/>. Default: off.</summary>
    [Display(Name = "Send password expiry reminders", Description = "Once a day, to people whose password expires soon. Accounts that are disabled, whose password never expires, or that need a smart card are skipped.", GroupName = "Password expiry reminders", Order = 20)]
    public bool RemindersEnabled { get; set; }

    /// <summary>
    /// How many days before expiry reminders go out, each at most once per password. Whole numbers from 1 to 90. Default:
    /// 14, 7, 3 and 1.
    /// </summary>
    [Display(Name = "Days before expiry", Description = "A reminder goes out when the password expires within each of these many days, once for each. For example 14, 7, 3 and 1.", GroupName = "Password expiry reminders", Order = 21)]
    [MaxLength(10)]
    public IReadOnlyList<string> ReminderDays { get; set; } = ["14", "7", "3", "1"];

    /// <summary>The time of day (hours:minutes, the broker's local time) reminders go out. Default: 08:00.</summary>
    [Display(Name = "Time of day", Description = "When reminders go out each day, as hours:minutes in the domain controller's time zone (24-hour clock).", GroupName = "Password expiry reminders", Order = 22)]
    [Required]
    [RegularExpression(@"^([01][0-9]|2[0-3]):[0-5][0-9]$", ErrorMessage = "Use hours:minutes on a 24-hour clock, for example 08:00.")]
    public string ReminderTime { get; set; } = "08:00";

    /// <summary>The OUs whose users get reminders, sub-OUs included. At least one is needed. Default: none.</summary>
    [Display(Name = "Users in these OUs", Description = "Sub-OUs included. Add the domain itself for everyone.", GroupName = "Password expiry reminders", Order = 23)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(50)]
    public IReadOnlyList<string> ReminderOus { get; set; } = [];

    /// <summary>When set, only members of these groups (nested membership counts) get reminders. Default: none (everyone in the OUs).</summary>
    [Display(Name = "Only members of these groups", Description = "Leave it empty for everyone in the OUs. If a group can't be found, no reminders go out until it's fixed.", GroupName = "Password expiry reminders", Order = 24)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(20)]
    public IReadOnlyList<string> ReminderGroups { get; set; } = [];

    /// <summary>The most reminders sent in one run; the soonest expiries go first. Default: 500.</summary>
    [Display(Name = "Most reminders per run", Description = "The soonest expiries go first; the rest wait for the next day.", GroupName = "Password expiry reminders", Order = 25)]
    [Range(1, 5000)]
    public int MaxRemindersPerRun { get; set; } = 500;

    /// <summary>How many reminders go out per minute at most, to spare the mail server. Default: 30.</summary>
    [Display(Name = "Reminders per minute", Description = "At most this many a minute, to spare the mail server.", GroupName = "Password expiry reminders", Order = 26)]
    [Range(1, 600)]
    public int RemindersPerMinute { get; set; } = 30;

    /// <summary>
    /// Obsolete: reminders are worded in Settings, Emails (<c>MailTemplates</c>, <c>PasswordExpiryReminder</c>). Wording saved
    /// here (this, <see cref="ReminderText"/> or <see cref="ReminderHtml"/>) still goes out while the reminder isn't changed
    /// there, so settings saved before keep working. Default: none.
    /// </summary>
    [Display(Name = "Subject (old setting)", Description = "No longer needed: word reminders under Emails, with a preview and a test. Wording saved here only counts while the reminder isn't changed there. Placeholders: {Name}, {Account}, {When}, {Days}, {ExpiresOn}, {ChangePasswordUrl}, {PortalUrl}.", GroupName = OldReminderGroup, Order = 30)]
    [MaxLength(200)]
    [RegularExpression(@"^[^\p{Cc}]*$", ErrorMessage = "Use one line of text.")]
    public string? ReminderSubject { get; set; }

    /// <summary>Obsolete, see <see cref="ReminderSubject"/>: the reminder as plain text. Default: none.</summary>
    [Display(Name = "Message (old setting)", Description = "No longer needed: word reminders under Emails. Plain text, with the same placeholders as the subject.", GroupName = OldReminderGroup, Order = 31)]
    [SettingEditor(SettingEditor.MultilineText)]
    [MaxLength(4000)]
    public string? ReminderText { get; set; }

    /// <summary>Obsolete, see <see cref="ReminderSubject"/>: the reminder as simple HTML. Default: none.</summary>
    [Display(Name = "Message as HTML (old setting)", Description = "No longer needed: word reminders under Emails. Simple formatting only (p, strong, em, ul, li, a with https links, style).", GroupName = OldReminderGroup, Order = 32)]
    [SettingEditor(SettingEditor.MultilineText)]
    [MaxLength(8000)]
    public string? ReminderHtml { get; set; }

    /// <summary>
    /// Whether wording was saved in the obsolete reminder settings: anything but empty or SHIP's old defaults (which Settings
    /// used to write out).
    /// </summary>
    public bool HasOldReminderWording =>
        IsChanged(ReminderSubject, DefaultReminderSubject) || IsChanged(ReminderText, DefaultReminderText) || !string.IsNullOrWhiteSpace(ReminderHtml);

    /// <summary>The portal's address as a URI, or null when it isn't set (or isn't usable).</summary>
    public Uri? Portal => PortalAddressProblem(PortalAddress) is null && !string.IsNullOrWhiteSpace(PortalAddress)
        ? new Uri(PortalAddress.Trim().TrimEnd('/') + "/", UriKind.Absolute)
        : null;

    /// <summary>The reminder thresholds as days, largest first. Only meaningful once the policy is valid.</summary>
    public IReadOnlyList<int> Thresholds =>
        [.. ReminderDays.Select(day => int.TryParse(day?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : 0)
            .Where(day => day is >= 1 and <= MaxReminderDays).Distinct().OrderDescending()];

    /// <summary>The time of day reminders go out, or null when it isn't valid.</summary>
    public TimeOnly? SendTime => TimeOnly.TryParseExact(ReminderTime, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time) ? time : null;

    /// <summary>Whether notices of <paramref name="kind"/> are on.</summary>
    public bool IsOn(SecurityEvent kind) => kind switch
    {
        SecurityEvent.PasswordChanged => PasswordChanged,
        SecurityEvent.RecoveryEmailChanged or SecurityEvent.MobileChanged or SecurityEvent.PushChannelChanged => ContactChanged,
        SecurityEvent.AuthenticatorAdded or SecurityEvent.AuthenticatorRemoved or SecurityEvent.AuthenticatorReset or SecurityEvent.RecoveryCodesReplaced => AuthenticatorChanged,
        SecurityEvent.SecurityQuestionsSaved or SecurityEvent.SecurityQuestionsCleared => SecurityQuestionsChanged,
        SecurityEvent.AccountUnlocked => AccountUnlocked,
        SecurityEvent.NewSignIn => NewSignIn,
        SecurityEvent.PasswordReset or SecurityEvent.PasswordSetWithLink => PasswordReset,
        _ => false,
    };

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (PortalAddressProblem(PortalAddress) is { } portal)
        {
            yield return new ValidationResult(portal, [nameof(PortalAddress)]);
        }

        var days = new HashSet<int>();
        foreach (var day in ReminderDays)
        {
            if (!int.TryParse(day?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var value) || value is < 1 or > MaxReminderDays)
            {
                yield return new ValidationResult($"\"{day}\" isn't a number of days from 1 to {MaxReminderDays}.", [nameof(ReminderDays)]);
                yield break;
            }

            if (!days.Add(value))
            {
                yield return new ValidationResult($"{value} is in the list twice.", [nameof(ReminderDays)]);
                yield break;
            }
        }

        foreach (var (name, template) in new[] { (nameof(ReminderSubject), ReminderSubject), (nameof(ReminderText), ReminderText), (nameof(ReminderHtml), ReminderHtml) })
        {
            if (ReminderTemplate.PlaceholderProblem(template) is { } problem)
            {
                yield return new ValidationResult(problem, [name]);
            }
        }

        if (ReminderTemplate.HtmlProblem(ReminderHtml) is { } html)
        {
            yield return new ValidationResult(html, [nameof(ReminderHtml)]);
        }

        if (RemindersEnabled)
        {
            if (string.IsNullOrWhiteSpace(PortalAddress))
            {
                yield return new ValidationResult("Reminders link to the change password page, so they need the portal's address.", [nameof(PortalAddress)]);
            }

            if (ReminderOus.Count == 0)
            {
                yield return new ValidationResult("Add at least one OU whose users get reminders (the domain itself for everyone).", [nameof(ReminderOus)]);
            }

            if (ReminderDays.Count == 0)
            {
                yield return new ValidationResult("Add at least one number of days.", [nameof(ReminderDays)]);
            }
        }
    }

    private static bool IsChanged(string? value, string standard) =>
        !string.IsNullOrWhiteSpace(value) &&
        !string.Equals(value.Replace("\r\n", "\n", StringComparison.Ordinal).Trim(), standard.Trim(), StringComparison.Ordinal);

    /// <summary>Why <paramref name="address"/> can't be the portal's address, or null (also when it's empty).</summary>
    internal static string? PortalAddressProblem(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            return null;
        }

        if (!Uri.TryCreate(address.Trim(), UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment) || address.Trim().Contains('#', StringComparison.Ordinal))
        {
            return "Enter the address as people open it, for example https://passwords.example.com.";
        }

        return uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)
            ? null
            : "Use an https address, so the links in emails can be trusted.";
    }
}
