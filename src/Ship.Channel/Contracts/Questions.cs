namespace Ship.Channel;

/// <summary>Setting up your own security questions, which password recovery can then ask.</summary>
public static class QuestionsOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="SecurityQuestionsStatus"/>: the rules and which questions you have set.</summary>
    public const string Mine = "questions.mine";

    /// <summary><see cref="SecurityQuestionsSaveRequest"/> → <see cref="SecurityQuestionsStatus"/>. Needs a recent sign-in.</summary>
    public const string Save = "questions.save";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to security questions. Generic ones (invalid session, invalid request) come from <see cref="BrokerErrorCodes"/>.</summary>
public static class QuestionsErrorCodes
{
    /// <summary>Security questions are turned off in the broker's policy.</summary>
    public const string Disabled = "questions_disabled";

    /// <summary>The questions or answers break a rule; the message says which.</summary>
    public const string InvalidAnswers = "questions_invalid";

    /// <summary>Saving answers needs a more recent sign-in. The portal sends the user back through sign-in.</summary>
    public const string ReauthenticationRequired = "questions_reauth_required";

    /// <summary>The broker couldn't store the answers (for example the directory refused the attribute).</summary>
    public const string NotSaved = "questions_not_saved";
}

/// <summary>What the policy asks of users' security questions.</summary>
/// <param name="Pool">The questions an administrator defined, to choose from.</param>
/// <param name="QuestionsToSet">How many questions each user answers.</param>
public sealed record SecurityQuestionsRules(
    IReadOnlyList<string> Pool,
    bool AllowCustomQuestions,
    int QuestionsToSet,
    int MinimumAnswerLength,
    int MaximumAnswerLength,
    int MaximumQuestionLength);

/// <summary>The signed-in user's security questions. Answers are never sent back, only the questions.</summary>
/// <param name="Enabled">False when the broker's policy turns security questions off; nothing else is filled in then.</param>
/// <param name="IsSet">The user has at least <see cref="SecurityQuestionsRules.QuestionsToSet"/> answers SHIP can check.</param>
/// <param name="NeedsUpgrade">The answers were saved by PWM; saving them again stores them in SHIP's stronger format.</param>
/// <param name="PromptToSetUp">The policy asks users without enough answers to set them up after signing in.</param>
/// <param name="RecentSignInUntil">Until when this session may save answers without signing in again.</param>
public sealed record SecurityQuestionsStatus(
    bool Enabled,
    bool IsSet,
    IReadOnlyList<string> Questions,
    bool NeedsUpgrade,
    DateTimeOffset? SetAt,
    bool PromptToSetUp,
    SecurityQuestionsRules? Rules,
    DateTimeOffset? RecentSignInUntil);

public sealed record SecurityAnswer(string Question, string Answer)
{
    public override string ToString() => $"{nameof(SecurityAnswer)} {{ Question = {Question} }}";
}

/// <summary>Payload of <see cref="QuestionsOperations.Save"/>: the complete new set, replacing any earlier one.</summary>
public sealed record SecurityQuestionsSaveRequest(SessionRequest Session, IReadOnlyList<SecurityAnswer> Answers)
{
    public override string ToString() => $"{nameof(SecurityQuestionsSaveRequest)} {{ Answers = {Answers?.Count} }}";
}
