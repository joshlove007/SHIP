using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Channel;

namespace Ship.Broker.Core.Operations;

/// <summary>Recovery's own attempt budget per account, separate from sign-in so one can't be used to lock the other.</summary>
public sealed class RecoveryThrottle(TimeProvider timeProvider)
{
    private readonly SignInThrottle _attempts = new(timeProvider);

    public bool TryReserveAttempt(string sid) => _attempts.TryReserveAttempt(sid);

    public void Reset(string sid) => _attempts.Reset(sid);
}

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

/// <summary>
/// <see cref="RecoveryOperations.Start"/>: emails a code to the account's recovery address if, and only if, the account
/// may use recovery. The answer and its timing are the same for every username.
/// </summary>
public sealed class RecoveryStartOperation(RecoveryCoordinator recovery, OneTimeCodeService codes) : IBrokerOperation
{
    public string Name => RecoveryOperations.Start;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryStartRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !RecoveryCoordinator.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var candidate = await recovery.Directory.FindRecoveryAccountAsync(login, cancellationToken);
        var reason = RecoveryEligibility.Refusal(candidate, recovery.Policy);
        IssuedCode? code = null;
        if (reason is null && !recovery.Throttle.TryReserveAttempt(candidate!.Account.Sid))
        {
            reason = "throttled after repeated attempts";
        }

        if (reason is null && (code = codes.Issue(RecoveryCoordinator.CodePurpose, candidate!.Account.Sid)) is null)
        {
            reason = "a code was sent less than a minute ago";
        }

        if (code is null)
        {
            RecoveryCoordinator.LogCodeNotSent(recovery.Logger, candidate?.Account.SamAccountName ?? login, reason!);
        }
        else
        {
            _ = recovery.SendInBackground(RecoveryCoordinator.CodeMail(candidate!, code), candidate!.Account.SamAccountName, isCode: true);
        }

        await recovery.HoldUntilFloorAsync(started, cancellationToken);
        return BrokerResponse.Ok(request.Id, new RecoveryStartResult(RecoveryCoordinator.StartMessage, OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime));
    }
}

/// <summary>
/// <see cref="RecoveryOperations.Verify"/>: checks the code and hands out a reset token bound to the portal session and
/// the account. Every failure gets the same answer after the same time.
/// </summary>
public sealed class RecoveryVerifyOperation(RecoveryCoordinator recovery, OneTimeCodeService codes, ResetTokenService tokens) : IBrokerOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Check the latest email we sent, or ask for a new code.";

    public string Name => RecoveryOperations.Verify;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryVerifyRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            input.Code is null ||
            !RecoveryCoordinator.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var candidate = await recovery.Directory.FindRecoveryAccountAsync(login, cancellationToken);
        var reason = RecoveryEligibility.Refusal(candidate, recovery.Policy);
        if (reason is not null && candidate is not null)
        {
            codes.Revoke(RecoveryCoordinator.CodePurpose, candidate.Account.Sid);
        }

        if (reason is null && !recovery.Throttle.TryReserveAttempt(candidate!.Account.Sid))
        {
            reason = "throttled after repeated attempts";
        }

        if (reason is null && codes.Verify(RecoveryCoordinator.CodePurpose, candidate!.Account.Sid, input.Code) != CodeCheck.Accepted)
        {
            reason = "wrong, expired or used-up code";
        }

        if (reason is not null)
        {
            RecoveryCoordinator.LogCodeRefused(recovery.Logger, candidate?.Account.SamAccountName ?? login, reason);
            await recovery.HoldUntilFloorAsync(started, cancellationToken);
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidCode, InvalidCodeMessage);
        }

        var account = candidate!.Account;
        var (token, expiresAt) = tokens.Issue(account, input.PortalSessionId);
        RecoveryCoordinator.LogCodeVerified(recovery.Logger, account.SamAccountName);
        return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(token, expiresAt, account.SamAccountName, account.DisplayName));
    }
}

/// <summary>
/// <see cref="RecoveryOperations.Reset"/>: with a valid reset token, checks the account is still eligible and sets the
/// new password using the broker's own rights. The token works once; it survives only a password the domain rejected.
/// </summary>
public sealed class RecoveryResetOperation(RecoveryCoordinator recovery, ResetTokenService tokens) : IBrokerOperation
{
    public const string InvalidTokenMessage = "This reset has expired or was already used. Start again to get a new code.";

    public string Name => RecoveryOperations.Reset;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryResetRequest>(request, out var input) ||
            !RecoveryCoordinator.IsValidPortalSession(input.PortalSessionId) ||
            !BrokerRequests.IsValidPassword(input.NewPassword))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        if (tokens.Claim(input.ResetToken, input.PortalSessionId) is not { } grant)
        {
            RecoveryCoordinator.LogResetRefused(recovery.Logger, "(unknown)", "the reset token is invalid, expired, already used or from another session");
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidToken, InvalidTokenMessage);
        }

        var spent = false;
        try
        {
            var candidate = await recovery.Directory.FindRecoveryAccountBySidAsync(grant.Sid, cancellationToken);
            var name = candidate?.Account.SamAccountName ?? grant.Sid;
            if (RecoveryEligibility.Refusal(candidate, recovery.Policy) is { } reason)
            {
                tokens.Spend(grant);
                spent = true;
                RecoveryCoordinator.LogResetRefused(recovery.Logger, name, reason);
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied, "This account can't reset its password here. Contact your administrator.");
            }

            var account = candidate!.Account;
            if (!recovery.Throttle.TryReserveAttempt(account.Sid))
            {
                RecoveryCoordinator.LogResetRefused(recovery.Logger, name, "throttled after repeated attempts");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "Too many attempts. Wait a few minutes and try again.");
            }

            if (await recovery.Directory.ResetPasswordAsync(account, input.NewPassword, cancellationToken) == PasswordResetOutcome.Rejected)
            {
                RecoveryCoordinator.LogResetRefused(recovery.Logger, name, "the new password breaks a domain rule");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                    "The new password doesn't meet the domain's rules. It may be too short or too simple, or match one of your recent passwords.");
            }

            tokens.Spend(grant);
            spent = true;
            recovery.Throttle.Reset(account.Sid);
            var unlocked = false;
            if (recovery.Policy.UnlockOnReset)
            {
                try
                {
                    await recovery.Directory.UnlockAsync(account, cancellationToken);
                    unlocked = true;
                }
#pragma warning disable CA1031 // The password is already reset; the user should hear that, and the admin gets the unlock failure.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    RecoveryCoordinator.LogUnlockFailed(recovery.Logger, name, ex);
                }
            }

            RecoveryCoordinator.LogPasswordReset(recovery.Logger, name, unlocked ? " (any lockout cleared)" : string.Empty);
            if (recovery.Policy.NotifyOnReset)
            {
                _ = recovery.SendInBackground(recovery.ResetNoticeMail(candidate), name, isCode: false);
            }

            return BrokerResponse.Ok(request.Id, new RecoveryResetResult(account.SamAccountName));
        }
        finally
        {
            if (!spent)
            {
                tokens.Release(grant);
            }
        }
    }
}
