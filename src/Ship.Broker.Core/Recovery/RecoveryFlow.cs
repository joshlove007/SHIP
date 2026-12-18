using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// The step after a proof succeeded: a reset token when the account's profile is satisfied, otherwise the next method to
/// use (its questions, or the emailed code). Only reached after the caller proved something, so it may say what's next.
/// </summary>
public sealed partial class RecoveryFlow(RecoveryProgress progress, ResetTokenService tokens, SecurityQuestions questions, IBrokerMailer mailer, ILogger<RecoveryFlow> logger)
{
    public const string MethodUnavailableMessage =
        "Your account needs another way of proving it's you that isn't set up yet (security questions or a recovery email). Contact your administrator to reset your password.";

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
        var next = profile.Next(state.Email, questionsProven, canUseEmail, questionsPossible: true);
        (IReadOnlyList<StoredResponse> Asked, ResponseFormat Format)? asked = null;
        if (next == RecoveryStep.Questions && (asked = await QuestionsAsync(candidate, profile, cancellationToken)) is null)
        {
            next = profile.Next(state.Email, questionsProven, canUseEmail, questionsPossible: false);
        }

        switch (next)
        {
            case RecoveryStep.Done:
                var (token, expiresAt) = tokens.Issue(account, portalSessionId, state.Email, questionsProven ? state.CorrectAnswers : 0);
                progress.Record(portalSessionId, account.Sid, keepUntil: expiresAt);
                return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(token, expiresAt, account.SamAccountName, account.DisplayName));
            case RecoveryStep.Questions:
                return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(
                    null, state.ExpiresAt, account.SamAccountName, account.DisplayName, [.. asked!.Value.Asked.Select(response => new RecoveryQuestion(response.Question))]));
            case RecoveryStep.Code:
                return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(null, state.ExpiresAt, account.SamAccountName, account.DisplayName, CodeNeeded: true));
            default:
                return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.MethodUnavailable, MethodUnavailableMessage);
        }
    }

    [LoggerMessage(EventId = 6116, Level = LogLevel.Error, Message = "Reading or using the security answers of {Account} for recovery failed (the store or the answer key), so they were treated as not set up.")]
    private static partial void LogAnswersUnreadable(ILogger logger, Exception exception, string account);
}