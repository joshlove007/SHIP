using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>What the three recovery operations share: the policy, the availability check, mail and the event log.</summary>
public sealed partial class RecoveryCoordinator(
    IOptions<RecoveryPolicy> policy,
    IBrokerMailer mailer,
    IRecoveryDirectory directory,
    RecoveryThrottle throttle,
    BrokerOperationOptions options,
    TimeProvider timeProvider,
    ILogger<RecoveryCoordinator> logger)
{
    public const string CodePurpose = "password-recovery";

    public const string StartMessage =
        "If that account exists and has a recovery email on file, we've sent a code to it. It can take a minute to arrive; check your spam folder too.";

    public const string UnavailableMessage = "Password recovery isn't available right now. Contact your administrator to reset your password.";

    public RecoveryPolicy Policy => policy.Value;

    public IRecoveryDirectory Directory => directory;

    public RecoveryThrottle Throttle => throttle;

    public ILogger Logger => logger;

    /// <summary>Null when recovery can run; otherwise the refusal to send, after logging why.</summary>
    public BrokerResponse? RefuseIfUnavailable(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var reason = !policy.Value.Enabled ? "it is turned off in the broker policy"
            : !mailer.IsConfigured ? "mail isn't configured on the broker"
            : null;
        if (reason is null)
        {
            return null;
        }

        LogUnavailable(logger, request.Operation, reason);
        return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.Unavailable, UnavailableMessage);
    }

    /// <summary>Waits until <see cref="BrokerOperationOptions.MinimumFailureDuration"/> has passed since <paramref name="started"/>.</summary>
    public async Task HoldUntilFloorAsync(long started, CancellationToken cancellationToken)
    {
        var remaining = options.MinimumFailureDuration - timeProvider.GetElapsedTime(started);
        if (remaining > TimeSpan.Zero)
        {
            await Task.Delay(remaining, timeProvider, cancellationToken);
        }
    }

    public long Now() => timeProvider.GetTimestamp();

    /// <summary>
    /// Sends in the background, so how long the mail server takes never shows in the broker's answer (that would tell
    /// an eligible account from an unknown one). Failures go to the event log.
    /// </summary>
    public Task SendInBackground(BrokerMail mail, string account, bool isCode) =>
        Task.Run(async () =>
        {
            try
            {
                await mailer.SendAsync(mail, CancellationToken.None);
                if (isCode)
                {
                    LogCodeSent(logger, account);
                }
            }
#pragma warning disable CA1031 // A background send has nobody to report to but the event log.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                if (isCode)
                {
                    LogCodeSendFailed(logger, account, ex);
                }
                else
                {
                    LogNoticeSendFailed(logger, account, ex);
                }
            }
        });

    public static BrokerMail CodeMail(RecoveryAccount account, IssuedCode code)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(code);
        var name = account.Account.DisplayName;
        var minutes = (int)OneTimeCodeService.Lifetime.TotalMinutes;
        var text =
            $"Hi {name},\n\n" +
            $"Someone asked to reset the password of the account {account.Account.SamAccountName}. If that was you, enter this code on the password reset page:\n\n" +
            $"    {code.Code}\n\n" +
            $"The code works once and expires in {minutes} minutes.\n\n" +
            "If you didn't ask for this, you can ignore this email: your password hasn't changed. Never share this code with anyone; nobody from IT will ask for it.\n";
        var html =
            "<div style=\"font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:15px;color:#0f172a;max-width:520px\">" +
            $"<p>Hi {WebUtility.HtmlEncode(name)},</p>" +
            $"<p>Someone asked to reset the password of the account <strong>{WebUtility.HtmlEncode(account.Account.SamAccountName)}</strong>. If that was you, enter this code on the password reset page:</p>" +
            $"<p style=\"font-size:28px;font-weight:700;letter-spacing:6px;font-family:Consolas,monospace;margin:24px 0\">{code.Code}</p>" +
            $"<p>The code works once and expires in {minutes} minutes.</p>" +
            "<p style=\"color:#475569\">If you didn't ask for this, you can ignore this email: your password hasn't changed. Never share this code with anyone; nobody from IT will ask for it.</p>" +
            "</div>";
        return new BrokerMail(account.RecoveryEmail!, "Your password reset code", text, html);
    }

    public BrokerMail ResetNoticeMail(RecoveryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        var name = account.Account.DisplayName;
        var when = timeProvider.GetUtcNow().ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture);
        var text =
            $"Hi {name},\n\n" +
            $"The password of the account {account.Account.SamAccountName} was reset on {when} using a code sent to this address.\n\n" +
            "If that was you, there's nothing else to do. If it wasn't, contact your administrator right away.\n";
        var html =
            "<div style=\"font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:15px;color:#0f172a;max-width:520px\">" +
            $"<p>Hi {WebUtility.HtmlEncode(name)},</p>" +
            $"<p>The password of the account <strong>{WebUtility.HtmlEncode(account.Account.SamAccountName)}</strong> was reset on {when} using a code sent to this address.</p>" +
            "<p>If that was you, there's nothing else to do. If it wasn't, <strong>contact your administrator right away</strong>.</p>" +
            "</div>";
        return new BrokerMail(account.RecoveryEmail!, "Your password was reset", text, html);
    }

    public static bool IsValidPortalSession(string? portalSessionId) => portalSessionId is { Length: >= 16 and <= 128 };

    [LoggerMessage(EventId = 6001, Level = LogLevel.Information, Message = "Recovery code sent to the recovery email of {Account}.")]
    public static partial void LogCodeSent(ILogger logger, string account);

    [LoggerMessage(EventId = 6002, Level = LogLevel.Warning, Message = "No recovery code sent for '{Login}': {Reason}.")]
    public static partial void LogCodeNotSent(ILogger logger, string login, string reason);

    [LoggerMessage(EventId = 6003, Level = LogLevel.Error, Message = "Sending the recovery code to the recovery email of {Account} failed.")]
    public static partial void LogCodeSendFailed(ILogger logger, string account, Exception exception);

    [LoggerMessage(EventId = 6004, Level = LogLevel.Information, Message = "Recovery code verified for {Account}.")]
    public static partial void LogCodeVerified(ILogger logger, string account);

    [LoggerMessage(EventId = 6005, Level = LogLevel.Warning, Message = "Recovery code refused for '{Login}': {Reason}.")]
    public static partial void LogCodeRefused(ILogger logger, string login, string reason);

    [LoggerMessage(EventId = 6006, Level = LogLevel.Information, Message = "Password of {Account} reset through recovery{Unlocked}.")]
    public static partial void LogPasswordReset(ILogger logger, string account, string unlocked);

    [LoggerMessage(EventId = 6007, Level = LogLevel.Warning, Message = "Password reset through recovery refused for {Account}: {Reason}.")]
    public static partial void LogResetRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 6008, Level = LogLevel.Warning, Message = "Password recovery ({Operation}) refused because {Reason}.")]
    public static partial void LogUnavailable(ILogger logger, string operation, string reason);

    [LoggerMessage(EventId = 6009, Level = LogLevel.Error, Message = "Sending the password reset notice to the recovery email of {Account} failed.")]
    public static partial void LogNoticeSendFailed(ILogger logger, string account, Exception exception);

    [LoggerMessage(EventId = 6010, Level = LogLevel.Error, Message = "The password of {Account} was reset, but unlocking the account failed.")]
    public static partial void LogUnlockFailed(ILogger logger, string account, Exception exception);
}
