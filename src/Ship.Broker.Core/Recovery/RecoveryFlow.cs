using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// The step after a proof succeeded: a reset token when the account's profile is satisfied, otherwise the next method to
/// use (its questions, the emailed code, or the authenticator app). Only reached after the caller proved something, so it
/// may say what's next.
/// </summary>
public sealed partial class RecoveryFlow(
    RecoveryProgress progress,
    ResetTokenService tokens,
    SecurityQuestions questions,
    Authenticators authenticators,
    IBrokerMailer mailer,
    PushSender push,
    PushDestinations pushDestinations,
    ILogger<RecoveryFlow> logger)
{
    public const string MethodUnavailableMessage =
        "Your account needs another way of proving it's you that isn't set up yet (security questions, a recovery email, a push channel or an authenticator app). Contact your administrator to reset your password.";

    /// <summary>
    /// Where this account's push code goes under <paramref name="profile"/>: its confirmed destination, on a channel that's on
    /// and can send; otherwise null. A destination, store or section that can't be used counts as none, so the failure looks
    /// like any other account.
    /// </summary>
    public async Task<PushDestination?> PushDestinationAsync(RecoveryAccount candidate, RecoveryProfile profile, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(profile);
        if (profile.PushCode == RecoveryMethodUse.Off || push.Policy is not { } current)
        {
            return null;
        }

        return await pushDestinations.UsableAsync(candidate.Account, current, cancellationToken) is { } destination && push.CanSend(current, destination.Kind)
            ? destination
            : null;
    }

    /// <summary>Whether this account can get an emailed code under <paramref name="profile"/>.</summary>
    public bool CanUseEmail(RecoveryAccount candidate, RecoveryProfile profile)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(profile);
        return profile.EmailCode != RecoveryMethodUse.Off && mailer.IsConfigured && !string.IsNullOrWhiteSpace(candidate.RecoveryEmail);
    }

    /// <summary>
    /// The questions this account is asked under <paramref name="profile"/>, with the format they're stored in, or null when
    /// it can't use questions. A store or answer key that can't be read counts as no answers, so the failure looks like any other account.
    /// </summary>
    public async Task<(IReadOnlyList<StoredResponse> Asked, ResponseFormat Format)?> QuestionsAsync(RecoveryAccount candidate, RecoveryProfile profile, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(profile);
        if (profile.SecurityQuestions == RecoveryMethodUse.Off || !questions.Policy.Enabled)
        {
            return null;
        }

        try
        {
            var (set, raw) = await questions.ReadAsync(candidate.Account, cancellationToken);
            return set is not null && questions.Select(candidate.Account, set, raw!) is { } asked ? (asked, set.Format) : null;
        }
#pragma warning disable CA1031 // Any store failure gets the same treatment as an account without answers.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogAnswersUnreadable(logger, ex, candidate.Account.SamAccountName);
            return null;
        }
    }

    /// <summary>
    /// The account's authenticator when <paramref name="profile"/> takes one and it can be used; otherwise null. A store or
    /// key that can't be read counts as none, so the failure looks like any other account. One in an attribute the account
    /// could have written itself counts as none too (<see cref="Authenticators.UserCanChangeItAsync"/>), in either format:
    /// anyone with the password could have put a PWM value there, and while SHIP's own format can't be forged without the
    /// broker's key, an older value of it (with recovery codes not yet marked used, or an authenticator since replaced) can
    /// be written back. The check is a logon as the user, which fails for a locked-out account: then it counts as none.
    /// </summary>
    public async Task<AuthenticatorRecord?> AuthenticatorAsync(RecoveryAccount candidate, RecoveryProfile profile, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(profile);
        // Only reached for a profile that uses authenticator apps, and recovery refuses every request while their section
        // can't be used (RecoveryCoordinator.RefuseIfUnavailable); should it break in between, it counts as none set up.
        if (profile.Authenticator == RecoveryMethodUse.Off || authenticators.PolicyOrNull is not { Enabled: true })
        {
            return null;
        }

        AuthenticatorRecord? record = null;
        try
        {
            record = (await authenticators.ReadAsync(candidate.Account, cancellationToken)).Record;
            if (record is not null && await authenticators.UserCanChangeItAsync(candidate.Account, "it isn't used for password recovery", cancellationToken))
            {
                record.Wipe();
                return null;
            }

            return record;
        }
#pragma warning disable CA1031 // Any store failure gets the same treatment as an account without an authenticator.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            record?.Wipe();
            LogAuthenticatorUnreadable(logger, ex, candidate.Account.SamAccountName);
            return null;
        }
        catch (OperationCanceledException)
        {
            record?.Wipe();
            throw;
        }
    }

    /// <summary>Whether the account can use its authenticator under <paramref name="profile"/> (<see cref="AuthenticatorAsync"/>), without keeping the secret.</summary>
    public async Task<bool> HasAuthenticatorAsync(RecoveryAccount candidate, RecoveryProfile profile, CancellationToken cancellationToken)
    {
        var record = await AuthenticatorAsync(candidate, profile, cancellationToken);
        record?.Wipe();
        return record is not null;
    }

    /// <summary>
    /// Whether the account has what <paramref name="profile"/> asks for set up, as recovery would find it, for telling an app.
    /// Recovery counts a method that can't be read as not set up; here the answer is null when it depends on one. A store that
    /// fails throws.
    /// </summary>
    public async Task<bool?> ReadinessAsync(RecoveryAccount candidate, RecoveryProfile profile, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(profile);
        var email = CanUseEmail(candidate, profile);
        var answers = await HasAnswersToReportAsync(candidate, profile, cancellationToken);
        var authenticator = await HasAuthenticatorToReportAsync(candidate, profile, cancellationToken);
        var pushed = await HasPushToReportAsync(candidate, profile, cancellationToken);
        bool Done(bool unread) => profile.Next(
            email, answers ?? unread, email, answers ?? unread, authenticator ?? unread, authenticator ?? unread,
            pushed ?? unread, pushed ?? unread) == RecoveryStep.Done;
        return Done(false) == Done(true) ? Done(false) : null;
    }

    private async Task<bool?> HasAnswersToReportAsync(RecoveryAccount candidate, RecoveryProfile profile, CancellationToken cancellationToken)
    {
        if (profile.SecurityQuestions == RecoveryMethodUse.Off || !questions.Policy.Enabled)
        {
            return false;
        }

        var (set, raw) = await questions.ReadAsync(candidate.Account, cancellationToken);
        if (set is null)
        {
            return raw is null ? false : null;
        }

        return questions.Select(candidate.Account, set, raw!) is not null;
    }

    private async Task<bool?> HasAuthenticatorToReportAsync(RecoveryAccount candidate, RecoveryProfile profile, CancellationToken cancellationToken)
    {
        if (profile.Authenticator == RecoveryMethodUse.Off)
        {
            return false;
        }

        if (authenticators.PolicyOrNull is not { } policy)
        {
            return null;
        }

        if (!policy.Enabled)
        {
            return false;
        }

        var read = await authenticators.ReadWithoutSecretAsync(candidate.Account, cancellationToken);
        if (read.Record is null)
        {
            return read.Unreadable ? null : false;
        }

        return !await authenticators.UserCanChangeItAsync(candidate.Account, "it isn't used for password recovery", cancellationToken);
    }

    private async Task<bool?> HasPushToReportAsync(RecoveryAccount candidate, RecoveryProfile profile, CancellationToken cancellationToken)
    {
        if (profile.PushCode == RecoveryMethodUse.Off)
        {
            return false;
        }

        if (push.Policy is not { } current)
        {
            return null;
        }

        if (!current.Enabled.Any())
        {
            return false;
        }

        var read = await pushDestinations.ReadAsync(candidate.Account, cancellationToken);
        if (read.Unreadable)
        {
            return null;
        }

        return PushDestinations.Usable(read, current) is { } destination && push.CanSend(current, destination.Kind);
    }

    public async Task<BrokerResponse> ContinueAsync(
        BrokerRequest request, RecoveryAccount candidate, RecoveryProfile profile, RecoveryProgress.State state, string portalSessionId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(state);
        var account = candidate.Account;
        var canUseEmail = CanUseEmail(candidate, profile);
        // Answers only count when enough of them were right for this profile (it may have changed since they were checked).
        var questionsProven = state.Questions && profile.AnswersSuffice(state.CorrectAnswers, questions.Policy.EffectiveQuestionsToAsk);
        var canUseAuthenticator = !state.Authenticator && await HasAuthenticatorAsync(candidate, profile, cancellationToken);
        var canUsePush = !state.Push && await PushDestinationAsync(candidate, profile, cancellationToken) is not null;
        var next = profile.Next(state.Email, questionsProven, canUseEmail, questionsPossible: true, state.Authenticator, canUseAuthenticator, state.Push, canUsePush);
        (IReadOnlyList<StoredResponse> Asked, ResponseFormat Format)? asked = null;
        if (next == RecoveryStep.Questions && (asked = await QuestionsAsync(candidate, profile, cancellationToken)) is null)
        {
            next = profile.Next(state.Email, questionsProven, canUseEmail, questionsPossible: false, state.Authenticator, canUseAuthenticator, state.Push, canUsePush);
        }

        switch (next)
        {
            case RecoveryStep.Done:
                var (token, expiresAt) = tokens.Issue(account, portalSessionId, state.Email, questionsProven ? state.CorrectAnswers : 0, state.Authenticator, state.Push, state.UsedPwmAnswers);
                progress.Record(portalSessionId, account.Sid, keepUntil: expiresAt);
                return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(
                    token, expiresAt, account.SamAccountName, account.DisplayName, CanReset: profile.CanResetPassword, CanUnlock: profile.CanUnlockOnly));
            case RecoveryStep.Questions:
                return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(
                    null, state.ExpiresAt, account.SamAccountName, account.DisplayName, [.. asked!.Value.Asked.Select(response => new RecoveryQuestion(response.Question))]));
            case RecoveryStep.Code:
                return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(null, state.ExpiresAt, account.SamAccountName, account.DisplayName, CodeNeeded: true));
            case RecoveryStep.Authenticator:
                return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(null, state.ExpiresAt, account.SamAccountName, account.DisplayName, AuthenticatorNeeded: true));
            case RecoveryStep.Push:
                return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(null, state.ExpiresAt, account.SamAccountName, account.DisplayName, PushNeeded: true));
            default:
                return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.MethodUnavailable, MethodUnavailableMessage);
        }
    }

    [LoggerMessage(EventId = 6116, Level = LogLevel.Error, Message = "Reading or using the security answers of {Account} for recovery failed (the store or the answer key), so they were treated as not set up.")]
    private static partial void LogAnswersUnreadable(ILogger logger, Exception exception, string account);

    [LoggerMessage(EventId = 1219, Level = LogLevel.Error, Message = "Reading the authenticator of {Account} for recovery failed, so it was treated as not set up.")]
    private static partial void LogAuthenticatorUnreadable(ILogger logger, Exception exception, string account);
}
