using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Mail;
using Ship.Core.Mail;

namespace Ship.Broker.Core.Registration;

/// <summary>
/// The emails about accounts that wait for approval: to the addresses in <see cref="RegistrationPolicy.NotifyAddresses"/>
/// when one arrives, and to the person once it's decided. Sent in the background: nobody waits for the mail server, and a
/// failure only goes to the event log.
/// </summary>
public sealed partial class RegistrationMail(
    IBrokerMailer mailer, MailComposer composer, PortalAddress portal, IOptionsMonitor<RegistrationPolicy> policy, TimeProvider timeProvider,
    ILogger<RegistrationMail> logger)
{
    public void Waiting()
    {
        if (!mailer.IsConfigured)
        {
            return;
        }

        var values = new Dictionary<string, string?>
        {
            [MailTemplates.ReviewLink] = portal.Current is { } address ? address.AbsoluteUri.TrimEnd('/') + "/admin/registrations" : null,
        };
        foreach (var to in policy.CurrentValue.NotifyAddresses.Where(to => !string.IsNullOrWhiteSpace(to)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            Send(composer.Compose(MailTemplateKind.RegistrationWaiting, to.Trim(), values), "an account waiting for approval");
        }
    }

    public void Decided(bool approved, string to, string displayName, string username)
    {
        if (!mailer.IsConfigured)
        {
            return;
        }

        var values = new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = displayName,
            [MailTemplates.Username] = username,
        };
        Send(composer.Compose(approved ? MailTemplateKind.RegistrationApproved : MailTemplateKind.RegistrationDeclined, to, values),
            approved ? "an approved account" : "a declined account");
    }

    private void Send(BrokerMail mail, string about) =>
        _ = Task.Run(async () =>
        {
            if (await Notifications.SecurityNoticeSender.TrySendAsync(mailer, mail, [], timeProvider, CancellationToken.None) is { } failure)
            {
                LogSendFailed(logger, failure, about);
            }
        });

    [LoggerMessage(EventId = 4011, Level = LogLevel.Error, Message = "Sending the email about {About} failed.")]
    private static partial void LogSendFailed(ILogger logger, Exception exception, string about);
}
