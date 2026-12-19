using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Recovery;
using Ship.Core.Mail;

namespace Ship.Broker.Core.Admin;

/// <summary>The message telling a user that an admin reset their password, in the wording set in Settings (Emails). It never contains the password.</summary>
public static class AdminMail
{
    /// <param name="admin">The admin's display name, so the user can tell a reset they asked for from one they didn't.</param>
    /// <param name="mustChange">Whether they'll be asked to choose their own password when they sign in.</param>
    public static BrokerMail PasswordReset(MailComposer composer, DirectoryAccount account, string address, string admin, DateTimeOffset resetAt, bool mustChange)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(account);
        return composer.Compose(MailTemplateKind.AdminPasswordReset, address, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = account.DisplayName,
            [MailTemplates.Username] = account.SamAccountName,
            [MailTemplates.SecureLink] = composer.SecureLinkFor(account),
            [MailTemplates.When] = RecoveryMail.When(resetAt),
            [MailTemplates.Admin] = admin,
            [MailTemplates.NextStep] = mustChange ? "When you sign in with it, you'll be asked to choose your own." : null,
        });
    }
}
