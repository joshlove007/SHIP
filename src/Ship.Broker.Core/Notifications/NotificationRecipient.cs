using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.Notifications;

/// <summary>Which of an account's addresses notices and reminders go to.</summary>
public enum NotificationRecipient
{
    /// <summary>The recovery email (otherMailbox), the address password recovery uses.</summary>
    [Display(Name = "Recovery email", Description = "The address password recovery sends codes to.")]
    RecoveryEmail,

    /// <summary>The recovery email, or the account's own email address (mail) when it has none.</summary>
    [Display(Name = "Recovery email, or the account's email", Description = "The account's own email address (mail) when it has no recovery email.")]
    RecoveryEmailOrMail,

    /// <summary>The account's own email address (mail).</summary>
    [Display(Name = "The account's email", Description = "The mail attribute, for example a work mailbox.")]
    Mail,

    /// <summary>Both, when they differ.</summary>
    [Display(Name = "Both", Description = "The recovery email and the account's email address.")]
    Both,
}
