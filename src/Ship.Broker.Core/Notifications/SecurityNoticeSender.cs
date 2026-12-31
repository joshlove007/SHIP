using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.PushChannels;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// Sends one queued <see cref="SecurityNotice"/>: looks up the account's addresses with the broker's rights, keeps to hourly
/// limits per account and per address (so repeated changes can't flood a mailbox), and tries each message a few times with
/// a pause in between before giving up and logging it. Each message ends with a "Wasn't me" link
/// (<see cref="SecureAccount.SecureAccountLinks"/>) when those are on.
/// </summary>
public sealed partial class SecurityNoticeSender(
    INotificationDirectory directory,
    IBrokerMailer mailer,
    ContactCodeThrottle throttle,
    IOptionsMonitor<NotificationsPolicy> policy,
    MailComposer composer,
    PushNotices push,
    TimeProvider timeProvider,
    ILogger<SecurityNoticeSender> logger)
{
    /// <summary>Notices one account may get per hour.</summary>
    public const int PerAccount = 10;

    /// <summary>Notices one address may get per hour.</summary>
    public const int PerAddress = 10;

    /// <summary>How long to wait before each try after the first.</summary>
    public static IReadOnlyList<TimeSpan> RetryDelays { get; } = [TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5)];

    public async Task SendAsync(SecurityNotice notice, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(notice);
        // Read again: the setting may have been turned off, or the section broken, while the notice waited.
        if (policy.CurrentOrNull() is not { } current || !current.IsOn(notice.Kind))
        {
            LogNotSent(logger, notice.Kind, notice.SamAccountName, "the notice was turned off, or the Notifications section can't be used");
            return;
        }

        // A changed push channel is told by email only: whoever changed it just confirmed the new one.
        var pushOn = push.On && notice.Kind != SecurityEvent.PushChannelChanged;
        if (!mailer.IsConfigured)
        {
            LogNotSent(logger, notice.Kind, notice.SamAccountName, "mail isn't set up");
            if (!pushOn)
            {
                return;
            }
        }

        NotificationContact? contact;
        try
        {
            contact = await directory.FindContactAsync(notice.Sid, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogLookupFailed(logger, ex, notice.Kind, notice.SamAccountName);
            return;
        }

        if (contact is null || !string.Equals(contact.Account.Sid, notice.Sid, StringComparison.OrdinalIgnoreCase))
        {
            LogNotSent(logger, notice.Kind, notice.SamAccountName, "the account wasn't found");
            return;
        }

        // Push first: its tries take seconds, while a failing mail server holds the email back for minutes of retries.
        if (pushOn)
        {
            var (subject, what) = NotificationMail.Describe(notice, contact.Account.SamAccountName);
            var advice = notice.Kind == SecurityEvent.AccountLocked
                ? NotificationMail.LockedAdvice(current.Portal is { } portal ? new Uri(portal, "forgot").ToString() : null)
                : notice.Admin is null ? "If it wasn't you, change your password and contact your administrator." : "If you didn't expect this, contact your administrator.";
            await push.SendAsync(contact.Account, new PushMessage(subject, what + " " + advice), notice.Kind.ToString(), cancellationToken);
        }

        if (mailer.IsConfigured)
        {
            await SendMailAsync(notice, contact, current, cancellationToken);
        }
    }

    private async Task SendMailAsync(SecurityNotice notice, NotificationContact contact, NotificationsPolicy current, CancellationToken cancellationToken)
    {
        // A changed recovery email isn't announced to itself (whoever changed it just set it; the old one is told by
        // Profile:NotifyPreviousRecoveryEmail), so the notice goes where it would if the account had none.
        var recoveryEmail = notice.Kind == SecurityEvent.RecoveryEmailChanged ? null : contact.RecoveryEmail;
        var addresses = NotificationAddresses.For(current.SendTo, recoveryEmail, contact.Mail);

        if (addresses.Count == 0)
        {
            LogNotSent(logger, notice.Kind, notice.SamAccountName, "the account has no address to send it to");
            return;
        }

        foreach (var address in addresses)
        {
            if (!throttle.TryReserve(
                    (Key(ContactCodeThrottle.AccountKey(notice.Sid)), PerAccount),
                    (Key(ContactCodeThrottle.AddressKey(address)), PerAddress)))
            {
                LogNotSent(logger, notice.Kind, notice.SamAccountName, "too many notices for this account or address in the last hour");
                continue;
            }

            var mail = NotificationMail.Security(composer, notice, contact, address, current);
            if (await TrySendAsync(mailer, mail, RetryDelays, timeProvider, cancellationToken) is { } failure)
            {
                LogSendFailed(logger, failure, notice.Kind, notice.SamAccountName, RetryDelays.Count + 1);
            }
            else
            {
                LogSent(logger, notice.Kind, notice.SamAccountName);
            }
        }
    }

    /// <summary>The hourly budgets of security notices, apart from codes and the other notices.</summary>
    internal static string Key(string key) => "security:" + key;

    /// <summary>Sends <paramref name="mail"/>, trying again after each of <paramref name="delays"/>; the last error, or null once it went out.</summary>
    internal static async Task<Exception?> TrySendAsync(
        IBrokerMailer mailer, BrokerMail mail, IReadOnlyList<TimeSpan> delays, TimeProvider timeProvider, CancellationToken cancellationToken)
    {
        Exception? last = null;
        for (var attempt = 0; attempt <= delays.Count; attempt++)
        {
            if (attempt > 0)
            {
                await Task.Delay(delays[attempt - 1], timeProvider, cancellationToken);
            }

            try
            {
                await mailer.SendAsync(mail, cancellationToken);
                return null;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                last = ex;
            }
        }

        return last;
    }

    [LoggerMessage(EventId = 6200, Level = LogLevel.Information, Message = "{Account} was sent a security notice: {Kind}.")]
    private static partial void LogSent(ILogger logger, SecurityEvent kind, string account);

    [LoggerMessage(EventId = 6201, Level = LogLevel.Warning, Message = "Security notice ({Kind}) for {Account} not sent: {Reason}.")]
    private static partial void LogNotSent(ILogger logger, SecurityEvent kind, string account, string reason);

    [LoggerMessage(EventId = 6202, Level = LogLevel.Error, Message = "Sending a security notice ({Kind}) to {Account} failed {Attempts} times, so it was dropped.")]
    private static partial void LogSendFailed(ILogger logger, Exception exception, SecurityEvent kind, string account, int attempts);

    [LoggerMessage(EventId = 6205, Level = LogLevel.Error, Message = "Looking up {Account} for a security notice ({Kind}) failed, so it wasn't sent.")]
    private static partial void LogLookupFailed(ILogger logger, Exception exception, SecurityEvent kind, string account);
}
