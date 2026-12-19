using System.Globalization;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Core.Mail;

namespace Ship.Broker.Core.Recovery;

/// <summary>The messages recovery sends to an account's recovery email, in the wording set in Settings (Emails).</summary>
public static class RecoveryMail
{
    public static BrokerMail Code(MailComposer composer, RecoveryAccount account, IssuedCode code)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(code);
        return composer.Compose(MailTemplateKind.RecoveryCode, account.RecoveryEmail!, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = account.Account.DisplayName,
            [MailTemplates.Username] = account.Account.SamAccountName,
            [MailTemplates.Code] = code.Code,
            [MailTemplates.ExpiresIn] = Minutes(OneTimeCodeService.Lifetime),
        });
    }

    /// <param name="how">How the reset was authorized, for example "using a code sent to this address".</param>
    /// <param name="clientAddress">The IP address the reset came from, as the portal saw it, when known.</param>
    public static BrokerMail ResetNotice(MailComposer composer, RecoveryAccount account, DateTimeOffset resetAt, string how = "using a code sent to this address", string? clientAddress = null)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(account);
        return composer.Compose(MailTemplateKind.PasswordResetNotice, account.RecoveryEmail!, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = account.Account.DisplayName,
            [MailTemplates.Username] = account.Account.SamAccountName,
            [MailTemplates.SecureLink] = composer.SecureLinkFor(account.Account),
            [MailTemplates.When] = When(resetAt) + (clientAddress is null ? string.Empty : " from " + clientAddress),
            [MailTemplates.How] = how,
        });
    }

    /// <summary>After too many wrong security answers: someone may be trying to take over the account.</summary>
    public static BrokerMail QuestionsLocked(MailComposer composer, RecoveryAccount account, int wrongAnswers, TimeSpan pause)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(account);
        return composer.Compose(MailTemplateKind.WrongAnswersNotice, account.RecoveryEmail!, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = account.Account.DisplayName,
            [MailTemplates.Username] = account.Account.SamAccountName,
            [MailTemplates.SecureLink] = composer.SecureLinkFor(account.Account),
            [MailTemplates.WrongAnswers] = wrongAnswers.ToString(CultureInfo.InvariantCulture),
            [MailTemplates.PausedFor] = Minutes(pause),
        });
    }

    /// <summary>"Forgot your username?": the names the account signs in with, sent to its recovery email.</summary>
    public static BrokerMail UsernameReminder(MailComposer composer, RecoveryAccount account)
    {
        ArgumentNullException.ThrowIfNull(composer);
        ArgumentNullException.ThrowIfNull(account);
        var sam = account.Account.SamAccountName;
        var upn = account.Account.UserPrincipalName;
        return composer.Compose(MailTemplateKind.UsernameReminder, account.RecoveryEmail!, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = account.Account.DisplayName,
            [MailTemplates.Username] = sam,
            [MailTemplates.SignInNames] = string.IsNullOrWhiteSpace(upn) || string.Equals(upn, sam, StringComparison.OrdinalIgnoreCase) ? sam : $"{sam} or {upn}",
        });
    }

    internal static string When(DateTimeOffset at) => at.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

    internal static string Minutes(TimeSpan time)
    {
        var minutes = (int)Math.Ceiling(time.TotalMinutes);
        return minutes == 1 ? "1 minute" : $"{minutes.ToString(CultureInfo.InvariantCulture)} minutes";
    }
}
