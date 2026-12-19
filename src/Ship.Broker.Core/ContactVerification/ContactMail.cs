using Ship.Broker.Core.Mail;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Recovery;
using Ship.Core.Mail;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>
/// The messages sent when someone confirms a new recovery email, and the notice to the address it replaced, in the wording
/// set in Settings (Emails).
/// </summary>
public static class ContactMail
{
    /// <summary>A code for a signed-in user who wants <paramref name="address"/> as their recovery email.</summary>
    public static BrokerMail ProfileCode(MailComposer composer, DirectoryAccount account, string address, IssuedCode code)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(code);
        return composer.Compose(MailTemplateKind.RecoveryEmailCode, address, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = account.DisplayName,
            [MailTemplates.Username] = account.SamAccountName,
            [MailTemplates.Code] = code.Code,
            [MailTemplates.ExpiresIn] = RecoveryMail.Minutes(OneTimeCodeService.Lifetime),
        });
    }

    /// <summary>A code for someone creating an account with <paramref name="address"/> as its recovery email.</summary>
    public static BrokerMail RegistrationCode(MailComposer composer, string address, IssuedCode code)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(code);
        return composer.Compose(MailTemplateKind.RegistrationCode, address, new Dictionary<string, string?>
        {
            [MailTemplates.Code] = code.Code,
            [MailTemplates.ExpiresIn] = RecoveryMail.Minutes(OneTimeCodeService.Lifetime),
        });
    }

    /// <summary>Tells <paramref name="previous"/> that it's no longer the account's recovery email.</summary>
    /// <param name="current">The new address (shown partly hidden), null when it was removed.</param>
    /// <param name="currentKnown">False when the change only partly went through and the new value couldn't be read back.</param>
    public static BrokerMail RecoveryEmailChanged(MailComposer composer, DirectoryAccount account, string previous, string? current, bool currentKnown, DateTimeOffset changedAt)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(account);
        var when = RecoveryMail.When(changedAt);
        var removed = currentKnown && string.IsNullOrWhiteSpace(current);
        var what = !currentKnown
            ? $"The recovery email of the account {account.SamAccountName} may have been changed on {when}."
            : removed
                ? $"The recovery email of the account {account.SamAccountName} was removed on {when}. Password reset codes won't be sent to this address any more."
                : $"The recovery email of the account {account.SamAccountName} was changed on {when}. Password reset codes now go to {Mask(current!)} instead of this address.";
        return composer.Compose(
            MailTemplateKind.RecoveryEmailChanged,
            previous,
            new Dictionary<string, string?>
            {
                [MailTemplates.DisplayName] = account.DisplayName,
                [MailTemplates.Username] = account.SamAccountName,
                [MailTemplates.SecureLink] = composer.SecureLinkFor(account),
                [MailTemplates.When] = when,
                [MailTemplates.Change] = what,
            },
            removed ? "Your recovery email was removed" : null);
    }

    /// <summary>"j***@example.net": enough for the owner to recognize, not enough to hand the address to whoever reads the old mailbox.</summary>
    internal static string Mask(string address)
    {
        var at = address.LastIndexOf('@');
        return at < 1 ? "***" : $"{address[0]}***{address[at..]}";
    }
}
