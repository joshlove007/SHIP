using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Profile;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>
/// Tells the old recovery email when a user changes or removes it in My profile (<see cref="ProfilePolicy.NotifyPreviousRecoveryEmail"/>),
/// so whoever owns it notices a change they didn't make. Mail goes out in the background; failures go to the event log.
/// Notices count against hourly limits per account and per address, so changing the address back and forth can't be
/// used to flood a mailbox; past the limit the change is still saved, without a notice.
/// </summary>
public sealed partial class RecoveryEmailNotice(
    IAccountDirectory directory,
    IOptionsMonitor<ProfilePolicy> policy,
    IBrokerMailer mailer,
    ContactCodeThrottle throttle,
    MailComposer composer,
    TimeProvider timeProvider,
    ILogger<RecoveryEmailNotice> logger)
{
    /// <summary>The recovery email before a change, read as the user; null when there's nobody to tell (notices off, no mail, no address).</summary>
    public async Task<string?> ReadPreviousAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        if (!policy.CurrentValue.NotifyPreviousRecoveryEmail || !mailer.IsConfigured)
        {
            return null;
        }

        var current = (await directory.ReadProfileAsUserAsync(account, cancellationToken)).RecoveryEmail?.Trim();
        return string.IsNullOrEmpty(current) ? null : current;
    }

    /// <summary>
    /// After the recovery email was saved (<see cref="ProfileWriteResult.Written"/> says so; a change that wasn't saved tells
    /// nobody): tells <paramref name="previous"/> unless the address stayed the same.
    /// </summary>
    /// <param name="written">What was written to the recovery email (null when it was cleared).</param>
    public void AfterWrite(DirectoryAccount account, string? previous, string? written)
    {
        ArgumentNullException.ThrowIfNull(account);
        var current = written?.Trim();
        if (previous is null || string.Equals(previous, current, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (!throttle.TryReserve(
                (ContactCodeThrottle.NoticeKey(ContactCodeThrottle.AccountKey(account.Sid)), ContactCodeThrottle.PerAccount),
                (ContactCodeThrottle.NoticeKey(ContactCodeThrottle.AddressKey(previous)), ContactCodeThrottle.PerAddress)))
        {
            LogThrottled(logger, account.SamAccountName);
            return;
        }

        var mail = ContactMail.RecoveryEmailChanged(composer, account, previous, current, timeProvider.GetUtcNow());
        _ = Task.Run(async () =>
        {
            try
            {
                await mailer.SendAsync(mail, CancellationToken.None);
                LogSent(logger, account.SamAccountName);
            }
#pragma warning disable CA1031 // A background send has nobody to report to but the event log.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogSendFailed(logger, ex, account.SamAccountName);
            }
        });
    }

    [LoggerMessage(EventId = 5107, Level = LogLevel.Information, Message = "The previous recovery email of {Account} was told that it was changed or removed.")]
    private static partial void LogSent(ILogger logger, string account);

    [LoggerMessage(EventId = 5108, Level = LogLevel.Error, Message = "Telling the previous recovery email of {Account} about the change failed.")]
    private static partial void LogSendFailed(ILogger logger, Exception exception, string account);

    [LoggerMessage(EventId = 5110, Level = LogLevel.Warning, Message = "The previous recovery email of {Account} wasn't told about a change: too many notices for this account or address in the last hour.")]
    private static partial void LogThrottled(ILogger logger, string account);

}
