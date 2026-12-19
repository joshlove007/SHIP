using Ship.Broker.Core.Mail;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Recovery;
using Ship.Core.Mail;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The messages the helpdesk sends to a user's recovery email, in the wording set in Settings (Emails): a code to read back,
/// and a "set your password" link.
/// </summary>
public static class HelpdeskMail
{
    /// <param name="helpdesk">The helpdesk user's display name, so the user can tell a call they made from one they didn't.</param>
    public static BrokerMail Code(MailComposer composer, DirectoryAccount account, string address, IssuedCode code, string helpdesk)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(code);
        return composer.Compose(MailTemplateKind.HelpdeskCode, address, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = account.DisplayName,
            [MailTemplates.Username] = account.SamAccountName,
            [MailTemplates.Helpdesk] = helpdesk,
            [MailTemplates.Code] = code.Code,
            [MailTemplates.ExpiresIn] = RecoveryMail.Minutes(OneTimeCodeService.Lifetime),
        });
    }

    /// <param name="link">The full address of the link, with the token.</param>
    public static BrokerMail Link(MailComposer composer, DirectoryAccount account, string address, string link, DateTimeOffset expiresAt, string helpdesk)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(link);
        return composer.Compose(MailTemplateKind.HelpdeskLink, address, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = account.DisplayName,
            [MailTemplates.Username] = account.SamAccountName,
            [MailTemplates.Helpdesk] = helpdesk,
            [MailTemplates.PasswordLink] = link,
            [MailTemplates.ExpiresAt] = RecoveryMail.When(expiresAt),
        });
    }
}
