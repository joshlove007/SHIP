using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Reset"/>: with a valid reset token, checks the account is still eligible and sets the
/// new password using the broker's own rights. The token works once; it survives only a password the domain rejected, or
/// one that breaks SHIP's password rules. Unlocking and the notice follow the account's recovery profile. The checks and
/// the reset run under the <see cref="DirectoryWriteLock"/>, taken once the token checks out (so only a finished recovery
/// ever waits for it): an admin making the account protected, or taking it out of recovery, can't land between them.
/// </summary>
public sealed partial class RecoveryResetOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    IAccountDirectory accounts,
    RecoveryProfiles profiles,
    RecoveryProgress progress,
    RecoveryThrottle throttle,
    ResetTokenService tokens,
    Questions.SecurityQuestions questions,
    PasswordQualityChecker quality,
    PushChannels.PushNotices pushNotices,
    DirectoryWriteLock writes,
    TimeProvider timeProvider,
    ILogger<RecoveryResetOperation> logger) : IBrokerOperation
{
    public const string InvalidTokenMessage = "This reset has expired or was already used. Start again to get a new code.";

    public string Name => RecoveryOperations.Reset;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryResetRequest>(request, out var input) ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId) ||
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
            LogResetRefused(logger, "(unknown)", "the reset token is invalid, expired, already used or from another session");
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidToken, InvalidTokenMessage);
        }

        var spent = false;
        try
        {
            // Busy leaves the token for another try, like any answer that changed nothing.
            using var held = await writes.TryEnterAsync(request, timeProvider, cancellationToken);
            if (held is null)
            {
                LogResetRefused(logger, grant.Sid, "SHIP was still making another change to the directory");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "SHIP is still making another change to the directory. Try again in a moment.");
            }

            // Checked again under the lock: a Settings change that held it may have just turned recovery off.
            if (recovery.RefuseIfUnavailable(request) is { } turnedOff)
            {
                return turnedOff;
            }

            var candidate = await directory.FindRecoveryAccountBySidAsync(grant.Sid, cancellationToken);
            AuditScope.AddTarget(null, grant.Sid);
            var name = candidate?.Account.SamAccountName ?? grant.Sid;
            var match = await profiles.MatchAsync(candidate, cancellationToken);
            if (match.Refusal is { } reason)
            {
                tokens.Spend(grant);
                spent = true;
                LogResetRefused(logger, name, reason);
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied, "This account can't reset its password here. Contact your administrator.");
            }

            var account = candidate!.Account;
            var profile = match.Profile!;

            // The token says what was proven to get it; the profile may have changed since (another profile now matches, or
            // its requirements were raised). Those proofs must still be enough on their own, or recovery starts over.
            var answersSuffice = profile.AnswersSuffice(grant.CorrectAnswers, questions.Policy.EffectiveQuestionsToAsk);
            if (profile.Next(grant.EmailProven, answersSuffice, emailPossible: false, questionsPossible: false, grant.AuthenticatorProven, pushProven: grant.PushProven) != RecoveryStep.Done)
            {
                tokens.Spend(grant);
                spent = true;
                progress.Clear(input.PortalSessionId, account.Sid);
                LogResetRefused(logger, name, $"recovery profile '{profile.Name}' now asks for more than was proven for this reset");
                return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidToken, InvalidTokenMessage);
            }

            if (!throttle.TryReserveAttempt(account.Sid))
            {
                LogResetRefused(logger, name, "throttled after repeated attempts");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "Too many attempts. Wait a few minutes and try again.");
            }

            // Like a password the domain rejects, one that breaks SHIP's rules leaves the token for another try.
            var rules = quality.Rules;
            var owner = await PasswordOwner.ReadAsync(accounts, account, rules, cancellationToken);
            var verdict = await quality.CheckAsync(rules, input.NewPassword, owner, "recovery", cancellationToken);
            if (!verdict.IsAllowed)
            {
                LogResetRefused(logger, name, "the new password breaks the password rules: " + verdict.Codes);
                return verdict.ToResponse(request);
            }

            PasswordResetOutcome outcome;
            try
            {
                outcome = await directory.ResetPasswordAsync(account, input.NewPassword, cancellationToken);
            }
            catch
            {
                // The change may have been applied even though the answer never arrived, so the token can't be trusted to
                // still be unused. Only an explicit rejection by the domain's rules leaves it for another try.
                tokens.Spend(grant);
                spent = true;
                throw;
            }

            if (outcome == PasswordResetOutcome.Rejected)
            {
                LogResetRefused(logger, name, "the new password breaks a domain rule");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                    "The new password doesn't meet the domain's rules. It may be too short or too simple, or match one of your recent passwords.");
            }

            tokens.Spend(grant);
            spent = true;
            throttle.Reset(account.Sid);
            var proven = progress.Get(input.PortalSessionId, account.Sid);
            progress.Clear(input.PortalSessionId, account.Sid);
            var unlocked = false;
            if (profile.UnlockOnReset)
            {
                try
                {
                    await directory.UnlockAsync(account, cancellationToken);
                    unlocked = true;
                }
#pragma warning disable CA1031 // The password is already reset; the user should hear that, and the admin gets the unlock failure.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    LogUnlockFailed(logger, ex, name);
                }
            }

            var how = HowProven(grant);
            LogPasswordReset(logger, name, how, profile.Name, unlocked ? " Any lockout was cleared." : string.Empty);
            if (profile.NotifyOnReset && !string.IsNullOrWhiteSpace(candidate.RecoveryEmail))
            {
                _ = recovery.SendInBackground(RecoveryMail.ResetNotice(recovery.Mail, candidate, recovery.UtcNow(), how, request.ClientAddress), name, isCode: false);
            }

            if (profile.NotifyOnReset && pushNotices.On)
            {
                var notice = new PushChannels.PushMessage(
                    "Your password was reset",
                    $"The password of your account {account.SamAccountName} was reset {how} on {RecoveryMail.When(recovery.UtcNow())}" +
                    (request.ClientAddress is { } client ? $" from {client}" : string.Empty) + ". If it wasn't you, contact your administrator right away.");
                _ = Task.Run(() => pushNotices.SendAsync(account, notice, "password reset", CancellationToken.None));
            }

            return BrokerResponse.Ok(request.Id, new RecoveryResetResult(account.SamAccountName, proven.UsedPwmAnswers || grant.UsedPwmAnswers, account.Sid));
        }
        finally
        {
            if (!spent)
            {
                tokens.Release(grant);
            }
        }
    }

    /// <summary>"using a code sent to this address and the account's security questions", for the log and the notice.</summary>
    internal static string HowProven(ResetGrant proven)
    {
        var parts = new[]
        {
            proven.EmailProven ? "a code sent to this address" : null,
            proven.QuestionsProven ? "the account's security questions" : null,
            proven.AuthenticatorProven ? "a code from the account's authenticator app" : null,
            proven.PushProven ? "a code sent to the account's push channel" : null,
        }.OfType<string>().ToList();
        return parts.Count switch
        {
            0 => "through password recovery",
            1 => "using " + parts[0],
            _ => "using " + string.Join(", ", parts[..^1]) + " and " + parts[^1],
        };
    }

    [LoggerMessage(EventId = 6006, Level = LogLevel.Information, Message = "Password of {Account} reset through recovery {How} (recovery profile '{Profile}').{Unlocked}")]
    private static partial void LogPasswordReset(ILogger logger, string account, string how, string profile, string unlocked);

    [LoggerMessage(EventId = 6007, Level = LogLevel.Warning, Message = "Password reset through recovery refused for {Account}: {Reason}.")]
    private static partial void LogResetRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 6010, Level = LogLevel.Error, Message = "The password of {Account} was reset, but unlocking the account failed.")]
    private static partial void LogUnlockFailed(ILogger logger, Exception exception, string account);
}
