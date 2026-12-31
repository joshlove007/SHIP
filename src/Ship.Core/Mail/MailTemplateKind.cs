using System.ComponentModel.DataAnnotations;

namespace Ship.Core.Mail;

/// <summary>Every email SHIP sends whose wording an admin can change (Settings, Emails). Names are stored in policy.json, so they never change.</summary>
public enum MailTemplateKind
{
    [Display(Name = "Password reset code", Description = "Sent to the recovery email when someone starts resetting a forgotten password.")]
    RecoveryCode,

    [Display(Name = "Password reset notice", Description = "Sent to the recovery email after a forgotten password was reset.")]
    PasswordResetNotice,

    [Display(Name = "Wrong security answers", Description = "Sent to the recovery email when answers are paused after too many wrong ones.")]
    WrongAnswersNotice,

    [Display(Name = "Username reminder", Description = "Sent to the recovery email from \"Forgot your username?\" on the sign-in page.")]
    UsernameReminder,

    [Display(Name = "Recovery email confirmation code", Description = "Sent to a new recovery email someone enters in My profile, to confirm it.")]
    RecoveryEmailCode,

    [Display(Name = "Recovery email changed", Description = "Sent to the old recovery email when it's changed or removed in My profile.")]
    RecoveryEmailChanged,

    [Display(Name = "Account registration code", Description = "Sent to the recovery email someone enters while creating an account.")]
    RegistrationCode,

    [Display(Name = "Password reset by an administrator", Description = "Sent to a user after an admin reset their password in the console.")]
    AdminPasswordReset,

    [Display(Name = "Helpdesk verification code", Description = "Sent to the recovery email when the helpdesk checks who they're talking to.")]
    HelpdeskCode,

    [Display(Name = "Helpdesk password link", Description = "Sent to the recovery email when the helpdesk sends a link to choose a new password.")]
    HelpdeskLink,

    [Display(Name = "Security notice", Description = "Sent after a change to an account its owner should know about (Settings, Notifications says which).")]
    SecurityNotice,

    [Display(Name = "Account about to be disabled or moved", Description = "Sent to someone whose account nobody has signed in to for a long time, before a scheduled stale account cleanup disables or moves it.")]
    StaleAccountWarning,

    [Display(Name = "Stale accounts to review", Description = "Sent to the admins listed in Settings, Stale account cleanup, after each scheduled run, with a link to its report.")]
    CleanupReport,

    [Display(Name = "Password expiry reminder", Description = "Sent before someone's password expires, when reminders are on in Settings, Notifications.")]
    PasswordExpiryReminder,

    [Display(Name = "New account waiting for approval", Description = "Sent to the addresses listed in Settings, Self-registration, when someone creates an account that waits for approval.")]
    RegistrationWaiting,

    [Display(Name = "Account approved", Description = "Sent to the recovery email of someone whose new account an admin approved.")]
    RegistrationApproved,

    [Display(Name = "Account declined", Description = "Sent to the recovery email of someone whose new account an admin declined.")]
    RegistrationDeclined,
}
