using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>A reset token in use: the account it's for, checked again, and the profile it falls under now.</summary>
public sealed class RecoveryGrantUse(ResetGrant grant, RecoveryAccount candidate, RecoveryProfile profile, ResetTokenService tokens)
{
    public ResetGrant Grant => grant;

    public RecoveryAccount Candidate => candidate;

    public RecoveryProfile Profile => profile;

    /// <summary>True once the token is used up.</summary>
    public bool Spent { get; private set; }

    public void Spend()
    {
        tokens.Spend(grant);
        Spent = true;
    }
}

/// <summary>
/// Everything both uses of a reset token (<see cref="RecoveryOperations.Reset"/> and <see cref="RecoveryOperations.Unlock"/>)
/// check first. The token works once; it survives only an attempt that changed nothing and can be tried again. The checks and
/// the change run under the <see cref="DirectoryWriteLock"/>, taken once the token checks out (so only a finished recovery
/// ever waits for it): an admin making the account protected, or taking it out of recovery, can't land between them.
/// </summary>
public sealed partial class RecoveryGrantGate(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    RecoveryProfiles profiles,
    RecoveryProgress progress,
    RecoveryThrottle throttle,
    ResetTokenService tokens,
    Questions.SecurityQuestions questions,
    DirectoryWriteLock writes,
    TimeProvider timeProvider,
    ILogger<RecoveryGrantGate> logger)
{
    public const string InvalidTokenMessage = "This reset has expired or was already used. Start again to get a new code.";

    public const string InvalidUnlockTokenMessage = "This has expired or was already used. Start again to get a new code.";

    /// <summary>
    /// Claims the token and checks the account is still eligible and that what was proven still meets its profile, then runs
    /// <paramref name="change"/>, which decides whether the token is used up (<see cref="RecoveryGrantUse.Spend"/>).
    /// </summary>
    /// <param name="allowed">Whether the account's profile lets the token do this.</param>
    /// <param name="unlocking">Whether the token is being used to unlock only, so refusals are worded and logged as that.</param>
    public async Task<BrokerResponse> RunAsync(
        BrokerRequest request, string? token, string portalSessionId, bool unlocking, Func<RecoveryProfile, bool> allowed,
        Func<RecoveryGrantUse, Task<BrokerResponse>> change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(allowed);
        ArgumentNullException.ThrowIfNull(change);
        Action<ILogger, string, string> refused = unlocking ? LogUnlockRefused : LogRefused;
        var expired = unlocking ? InvalidUnlockTokenMessage : InvalidTokenMessage;
        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        if (tokens.Claim(token, portalSessionId) is not { } grant)
        {
            refused(logger, "(unknown)", "the reset token is invalid, expired, already used or from another session");
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidToken, expired);
        }

        var spent = false;
        RecoveryGrantUse? use = null;
        try
        {
            // Busy leaves the token for another try, like any answer that changed nothing.
            using var held = await writes.TryEnterAsync(request, timeProvider, cancellationToken);
            if (held is null)
            {
                refused(logger, grant.Sid, "SHIP was still making another change to the directory");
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
                refused(logger, name, reason);
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied, unlocking ? "This account can't be unlocked here. Contact your administrator." : "This account can't reset its password here. Contact your administrator.");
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
                progress.Clear(portalSessionId, account.Sid);
                refused(logger, name, $"recovery profile '{profile.Name}' now asks for more than was proven for this reset");
                return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidToken, expired);
            }

            if (!allowed(profile))
            {
                refused(logger, name, $"recovery profile '{profile.Name}' doesn't allow this");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied, "That isn't allowed for this account. Contact your administrator.");
            }

            if (!throttle.TryReserveAttempt(account.Sid))
            {
                refused(logger, name, "throttled after repeated attempts");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "Too many attempts. Wait a few minutes and try again.");
            }

            use = new RecoveryGrantUse(grant, candidate, profile, tokens);
            return await change(use);
        }
        finally
        {
            if (!spent && use?.Spent != true)
            {
                tokens.Release(grant);
            }
        }
    }

    [LoggerMessage(EventId = 6007, Level = LogLevel.Warning, Message = "Password reset through recovery refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 6014, Level = LogLevel.Warning, Message = "Unlock through recovery refused for {Account}: {Reason}.")]
    private static partial void LogUnlockRefused(ILogger logger, string account, string reason);
}
