using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>What the recovery operations share: the availability check, the timing floor and sending mail.</summary>
public sealed partial class RecoveryCoordinator(
    IOptionsMonitor<RecoveryPolicy> policy,
    IOptionsMonitor<SecurityQuestionsPolicy> questionsPolicy,
    IOptionsMonitor<AuthenticatorPolicy> authenticatorPolicy,
    IBrokerMailer mailer,
    MailComposer composer,
    PushSender push,
    BrokerOperationOptions options,
    TimeProvider timeProvider,
    ILogger<RecoveryCoordinator> logger)
{
    public const string CodePurpose = "password-recovery";

    /// <summary>Codes sent to the push channel are kept apart from emailed ones, so each proves its own channel.</summary>
    public const string PushCodePurpose = "password-recovery-push";

    /// <summary>What a push code is tied to: the destination it went to, so it stops working once that's changed or removed.</summary>
    public static string PushBinding(PushDestination destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        return $"{destination.Kind}\n{destination.Address}\n{destination.Endpoint}";
    }

    public const string UnavailableMessage = "Password recovery isn't available right now. Contact your administrator to reset your password.";


    /// <summary>Null when recovery can run; otherwise the refusal to send, after logging why.</summary>
    public BrokerResponse? RefuseIfUnavailable(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        // Recovery depends on both sections, so either one being refused fails every recovery request here, before any
        // account is looked up: the same failure whoever asks. (Mail that can't be used counts as not configured.) So does
        // the Authenticator section, but only while a profile takes authenticator codes; otherwise recovery never reads it.
        var current = policy.CurrentValue;
        _ = questionsPolicy.CurrentValue;
        if (UsesAuthenticator(current))
        {
            _ = authenticatorPolicy.CurrentValue;
        }

        var reason = !current.Enabled ? "it is turned off in the broker policy"
            : !mailer.IsConfigured && !WorksWithoutMail(current) ? "mail isn't configured on the broker"
            : null;
        if (reason is null)
        {
            return null;
        }

        LogUnavailable(logger, request.Operation, reason);
        return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.Unavailable, UnavailableMessage);
    }

    /// <summary>Whether any profile emails codes (and mail works). Says nothing about any one account.</summary>
    public bool CodeOffered => mailer.IsConfigured && policy.CurrentValue.AllProfiles.Any(profile => profile.EmailCode != RecoveryMethodUse.Off);

    /// <summary>Whether any profile lets an account start with security questions. Says nothing about any one account.</summary>
    public bool QuestionsOffered => questionsPolicy.CurrentValue.Enabled &&
        policy.CurrentValue.AllProfiles.Any(profile => profile.SecurityQuestions != RecoveryMethodUse.Off && profile.EmailCode != RecoveryMethodUse.Required);

    /// <summary>Whether any profile takes a code from an authenticator app. Says nothing about any one account.</summary>
    public bool AuthenticatorOffered => UsesAuthenticator(policy.CurrentValue) && authenticatorPolicy.CurrentValue.Enabled;

    /// <summary>Whether any profile sends codes to a push channel, and a channel can send. Says nothing about any one account.</summary>
    public bool PushOffered => UsesPush(policy.CurrentValue) && PushUsable;

    // Push channels are an extra for recovery: while their section can't be used, they count as off (never as a refusal of
    // recovery itself), so an unrelated broken section can't stop email codes.
    private bool PushUsable => push.Policy is { } current && current.Enabled.Any(kind => push.CanSend(current, kind));

    private static bool UsesPush(RecoveryPolicy current) => current.AllProfiles.Any(profile => profile.PushCode != RecoveryMethodUse.Off);

    private static bool UsesAuthenticator(RecoveryPolicy current) => current.AllProfiles.Any(profile => profile.Authenticator != RecoveryMethodUse.Off);

    /// <summary>Builds recovery's emails in the wording set in Settings (Emails).</summary>
    public MailComposer Mail => composer;

    public long Now() => timeProvider.GetTimestamp();

    public DateTimeOffset UtcNow() => timeProvider.GetUtcNow();

    /// <summary>Waits until <see cref="BrokerOperationOptions.MinimumFailureDuration"/> has passed since <paramref name="started"/>.</summary>
    public Task HoldUntilFloorAsync(long started, CancellationToken cancellationToken) =>
        HoldUntilFloorAsync(started, TimeSpan.Zero, cancellationToken);

    /// <summary>Waits until the floor, or <paramref name="atLeast"/> if that's longer, has passed since <paramref name="started"/>.</summary>
    public async Task HoldUntilFloorAsync(long started, TimeSpan atLeast, CancellationToken cancellationToken)
    {
        var remaining = TimeLeft(started, atLeast);
        if (remaining > TimeSpan.Zero)
        {
            await Task.Delay(remaining, timeProvider, cancellationToken);
        }
    }

    /// <summary>How long until the floor (or <paramref name="atLeast"/>, if longer) has passed since <paramref name="started"/>.</summary>
    public TimeSpan TimeLeft(long started, TimeSpan atLeast) =>
        (atLeast > options.MinimumFailureDuration ? atLeast : options.MinimumFailureDuration) - timeProvider.GetElapsedTime(started);

    /// <summary>
    /// Sends in the background, so how long the mail server takes never shows in the broker's answer (that would tell
    /// an eligible account from an unknown one). Failures go to the event log.
    /// </summary>
    public Task SendInBackground(BrokerMail mail, string account, bool isCode) =>
        mailer.IsConfigured ? Send(mail, account, isCode ? MailKind.Code : MailKind.ResetNotice) : Task.CompletedTask;

    /// <summary>Tells the recovery address that answers are paused after too many wrong ones, in the background like the rest.</summary>
    public Task SendLockoutNoticeInBackground(BrokerMail mail, string account) =>
        mailer.IsConfigured ? Send(mail, account, MailKind.LockoutNotice) : Task.CompletedTask;

    // Without mail some profiles still work, with security questions, an authenticator app or a push channel.
    private bool WorksWithoutMail(RecoveryPolicy current)
    {
        var questions = questionsPolicy.CurrentValue.Enabled;
        var authenticator = UsesAuthenticator(current) && authenticatorPolicy.CurrentValue.Enabled;
        var pushed = UsesPush(current) && PushUsable;
        return (questions || authenticator || pushed) && current.AllProfiles.Any(profile =>
            profile.Next(false, false, emailPossible: false, questionsPossible: questions, authenticatorPossible: authenticator, pushPossible: pushed) != RecoveryStep.Impossible);
    }

    /// <summary>
    /// Sends a recovery code to a push channel in the background, so how long the service takes never shows in the broker's
    /// answer. Failures go to the event log, without the destination or the code.
    /// </summary>
    public Task SendPushInBackground(PushDestination destination, PushMessage message, string account) =>
        Task.Run(async () =>
        {
            try
            {
                await push.SendAsync(destination, message, CancellationToken.None);
                LogPushCodeSent(logger, account, destination.Kind);
            }
#pragma warning disable CA1031 // A background send has nobody to report to but the event log; only safe reasons are logged.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogPushCodeSendFailed(logger, account, destination.Kind, ex is PushSendException ? ex.Message : ex.GetType().Name);
            }
        });

    private Task Send(BrokerMail mail, string account, MailKind kind) =>
        Task.Run(async () =>
        {
            try
            {
                await mailer.SendAsync(mail, CancellationToken.None);
                if (kind == MailKind.Code)
                {
                    LogCodeSent(logger, account);
                }
            }
#pragma warning disable CA1031 // A background send has nobody to report to but the event log.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                switch (kind)
                {
                    case MailKind.Code:
                        LogCodeSendFailed(logger, ex, account);
                        break;
                    case MailKind.ResetNotice:
                        LogNoticeSendFailed(logger, ex, account);
                        break;
                    default:
                        LogLockoutNoticeSendFailed(logger, ex, account);
                        break;
                }
            }
        });

    /// <summary>
    /// Looks the account up, turning a directory failure into "no account": an error that only existing accounts could
    /// trigger would otherwise skip the uniform answer and timing and reveal which accounts exist.
    /// </summary>
    public async Task<(RecoveryAccount? Candidate, string? LookupFailure)> FindCandidateAsync(IRecoveryDirectory directory, string login, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(directory);
        try
        {
            var candidate = await directory.FindRecoveryAccountAsync(login, cancellationToken);
            if (candidate is not null)
            {
                AuditScope.AddTarget(null, candidate.Account.Sid);
            }

            return (candidate, null);
        }
#pragma warning disable CA1031 // Any directory failure gets the same refusal as everything else.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogLookupFailed(logger, ex, login);
            return (null, "the directory lookup failed");
        }
    }

    [LoggerMessage(EventId = 6410, Level = LogLevel.Information, Message = "Recovery code sent to the {Kind} push channel of {Account}.")]
    private static partial void LogPushCodeSent(ILogger logger, string account, PushChannelKind kind);

    [LoggerMessage(EventId = 6412, Level = LogLevel.Error, Message = "Sending the recovery code to the {Kind} push channel of {Account} failed: {Reason}.")]
    private static partial void LogPushCodeSendFailed(ILogger logger, string account, PushChannelKind kind, string reason);

    [LoggerMessage(EventId = 6012, Level = LogLevel.Error, Message = "Looking up '{Login}' for password recovery failed, so it was refused like any other.")]
    private static partial void LogLookupFailed(ILogger logger, Exception exception, string login);

    [LoggerMessage(EventId = 6001, Level = LogLevel.Information, Message = "Recovery code sent to the recovery email of {Account}.")]
    private static partial void LogCodeSent(ILogger logger, string account);

    [LoggerMessage(EventId = 6003, Level = LogLevel.Error, Message = "Sending the recovery code to the recovery email of {Account} failed.")]
    private static partial void LogCodeSendFailed(ILogger logger, Exception exception, string account);

    [LoggerMessage(EventId = 6008, Level = LogLevel.Warning, Message = "Password recovery ({Operation}) refused: {Reason}.")]
    private static partial void LogUnavailable(ILogger logger, string operation, string reason);

    [LoggerMessage(EventId = 6009, Level = LogLevel.Error, Message = "Sending the password reset notice to the recovery email of {Account} failed.")]
    private static partial void LogNoticeSendFailed(ILogger logger, Exception exception, string account);

    [LoggerMessage(EventId = 6109, Level = LogLevel.Error, Message = "Sending the notice about wrong security answers to the recovery email of {Account} failed.")]
    private static partial void LogLockoutNoticeSendFailed(ILogger logger, Exception exception, string account);

    private enum MailKind
    {
        Code,
        ResetNotice,
        LockoutNotice,
    }
}
