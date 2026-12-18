using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>What the three recovery operations share: the availability check, the timing floor and sending mail.</summary>
public sealed partial class RecoveryCoordinator(
    IOptionsMonitor<RecoveryPolicy> policy,
    IBrokerMailer mailer,
    BrokerOperationOptions options,
    TimeProvider timeProvider,
    ILogger<RecoveryCoordinator> logger)
{
    public const string CodePurpose = "password-recovery";

    public const string UnavailableMessage = "Password recovery isn't available right now. Contact your administrator to reset your password.";

    /// <summary>Null when recovery can run; otherwise the refusal to send, after logging why.</summary>
    public BrokerResponse? RefuseIfUnavailable(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var reason = !policy.CurrentValue.Enabled ? "it is turned off in the broker policy"
            : !mailer.IsConfigured ? "mail isn't configured on the broker"
            : null;
        if (reason is null)
        {
            return null;
        }

        LogUnavailable(logger, request.Operation, reason);
        return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.Unavailable, UnavailableMessage);
    }

    public long Now() => timeProvider.GetTimestamp();

    public DateTimeOffset UtcNow() => timeProvider.GetUtcNow();

    /// <summary>Waits until <see cref="BrokerOperationOptions.MinimumFailureDuration"/> has passed since <paramref name="started"/>.</summary>
    public async Task HoldUntilFloorAsync(long started, CancellationToken cancellationToken)
    {
        var remaining = options.MinimumFailureDuration - timeProvider.GetElapsedTime(started);
        if (remaining > TimeSpan.Zero)
        {
            await Task.Delay(remaining, timeProvider, cancellationToken);
        }
    }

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
                    LogCodeSendFailed(logger, ex, account);
                }
                else
                {
                    LogNoticeSendFailed(logger, ex, account);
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
            return (await directory.FindRecoveryAccountAsync(login, cancellationToken), null);
        }
#pragma warning disable CA1031 // Any directory failure gets the same refusal as everything else.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogLookupFailed(logger, ex, login);
            return (null, "the directory lookup failed");
        }
    }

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
}
