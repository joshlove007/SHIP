using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Questions;

/// <summary>
/// The <c>SecurityQuestions</c> section of the broker policy (<c>policy.json</c> on the DC): which questions users answer
/// in My profile, and where and how the answers are kept. Recovery profiles (<see cref="Recovery.RecoveryPolicy"/>) decide
/// who may use them to reset a password.
/// </summary>
/// <example>
/// <code>
/// "SecurityQuestions": {
///   "Enabled": true,
///   "Questions": [ "What street did you grow up on?", "What was the name of your first pet?" ],
///   "AllowCustomQuestions": false,
///   "QuestionsToSet": 3,
///   "QuestionsToAsk": 2,
///   "Storage": "DirectoryAttribute",
///   "Attribute": "pwmResponseSet"
/// }
/// </code>
/// </example>
[SettingsSection("Security questions", Description = "Questions users answer in My profile, which password recovery can ask.", Order = 41)]
public sealed class SecurityQuestionsPolicy : IValidatableObject, IEveryTimeAge
{
    public const string SectionName = "SecurityQuestions";

    /// <summary>The name PWM uses, so answers people already set up in PWM keep working.</summary>
    public const string DefaultAttribute = "pwmResponseSet";

    public const int MaxQuestionLength = 200;

    /// <summary>Lets users set up security questions in My profile. Default: off.</summary>
    [Display(Name = "Let users set up security questions", Description = "In My profile. Recovery profiles decide who may use them to reset a password.", GroupName = "General", Order = 1)]
    public bool Enabled { get; set; }

    /// <summary>After signing in, users without enough answers are asked to set them up (they can skip it). Default: off.</summary>
    [Display(Name = "Ask users to set them up after signing in", GroupName = "General", Order = 2)]
    public bool PromptAfterSignIn { get; set; }

    /// <summary>Saving answers needs a sign-in at most this old. Default: 15 minutes.</summary>
    [Display(Name = "Recent sign-in needed to save answers", Description = "Saving answers needs a confirm at most this old. Only matters while its group is set to Every time, and only below 5 minutes: a confirm then counts for one action, or for 5 minutes if unused, whichever is shorter.", GroupName = "General", Order = 3)]
    [Range(typeof(TimeSpan), "00:01:00", "1.00:00:00")]
    public TimeSpan SaveMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    TimeSpan IEveryTimeAge.EveryTimeAge { get => SaveMaxSignInAge; set => SaveMaxSignInAge = value; }

    /// <summary>The questions users choose from. A list here replaces the default list. Default: eight common questions.</summary>
    [Display(Name = "Questions", Description = "The questions users choose from.", GroupName = "Questions", Order = 10)]
    [MaxLength(100)]
    public IReadOnlyList<string> Questions { get; set; } =
    [
        "What street did you grow up on?",
        "What was the name of your first pet?",
        "What was the name of your first school?",
        "In what city were you born?",
        "What was the make of your first car?",
        "What is your oldest cousin's first name?",
        "What was your childhood nickname?",
        "In what city did your parents meet?",
    ];

    /// <summary>Lets users write their own questions instead of picking from <see cref="Questions"/>. Default: off.</summary>
    [Display(Name = "Users may write their own questions", Description = "Their own questions are harder to guess from outside, but some people pick weak ones.", GroupName = "Questions", Order = 11)]
    public bool AllowCustomQuestions { get; set; }

    /// <summary>How many questions each user answers. Default: 3.</summary>
    [Display(Name = "Questions to answer when setting up", GroupName = "Questions", Order = 12)]
    [Range(1, 10)]
    public int QuestionsToSet { get; set; } = 3;

    /// <summary>
    /// How many of a user's questions recovery asks, picked at random once per set of answers (so asking again shows the
    /// same ones). The same for every account, so the number never hints at a recovery profile. Users with fewer answers
    /// than this can't recover with questions. Default: 2.
    /// </summary>
    [Display(Name = "Questions asked during recovery", Description = "Recovery profiles decide how many of them must be right.", GroupName = "Questions", Order = 13)]
    [Range(1, 10)]
    public int QuestionsToAsk { get; set; } = 2;

    /// <summary>The shortest answer accepted when setting up, after trimming. Default: 4.</summary>
    [Display(Name = "Shortest answer", GroupName = "Answers", Order = 20)]
    [Range(1, 100)]
    public int MinimumAnswerLength { get; set; } = 4;

    /// <summary>The longest answer accepted when setting up. Default: 200.</summary>
    [Display(Name = "Longest answer", GroupName = "Answers", Order = 21)]
    [Range(1, 500)]
    public int MaximumAnswerLength { get; set; } = 200;

    /// <summary>Ignores upper and lower case in answers. Applies to answers saved from now on. Default: on.</summary>
    [Display(Name = "Ignore case in answers", GroupName = "Answers", Order = 22)]
    public bool CaseInsensitive { get; set; } = true;

    /// <summary>Where answers are kept. Default: <see cref="ResponseStorage.DirectoryAttribute"/>.</summary>
    [Display(Name = "Where answers are stored", Description = "An attribute on the user in Active Directory (where PWM keeps them), or encrypted files SHIP keeps (on the domain controller, or in direct LDAP mode in the portal's key folder).", GroupName = "Storage", Order = 30)]
    public ResponseStorage Storage { get; set; } = ResponseStorage.DirectoryAttribute;

    /// <summary>The attribute that holds answers when <see cref="Storage"/> is the directory. Default: <c>pwmResponseSet</c>.</summary>
    [Display(Name = "Attribute", Description = "Mark it confidential in the schema so ordinary users can't read it.", GroupName = "Storage", Order = 31)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [Required]
    [RegularExpression("^[A-Za-z][A-Za-z0-9-]{0,63}$")]
    public string Attribute { get; set; } = DefaultAttribute;

    /// <summary>Wrong answers per account, during recovery, before answers are refused for <see cref="LockoutDuration"/>. Default: 5.</summary>
    [Display(Name = "Wrong answers before a pause", GroupName = "Protection", Order = 40)]
    [Range(1, 50)]
    public int MaxWrongAnswers { get; set; } = 5;

    /// <summary>How long answers are refused after too many wrong ones. Default: 30 minutes.</summary>
    [Display(Name = "Pause after too many wrong answers", GroupName = "Protection", Order = 41)]
    [Range(typeof(TimeSpan), "00:01:00", "7.00:00:00")]
    public TimeSpan LockoutDuration { get; set; } = TimeSpan.FromMinutes(30);

    /// <summary>
    /// The admin-defined questions, tidied like every question SHIP compares (<see cref="QuestionText"/>), without blanks or
    /// repeats, so a question picked verbatim from the list always matches it.
    /// </summary>
    public IReadOnlyList<string> Pool =>
        [.. Questions.Where(question => !string.IsNullOrWhiteSpace(question)).Select(QuestionText).Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>
    /// How questions are compared everywhere (the admin's list, saving, recovery): <see cref="AnswerText.Normalize"/> keeping
    /// case, so surrounding spaces, runs of spaces and compatibility forms don't make two spellings different questions.
    /// </summary>
    public static string QuestionText(string question) => AnswerText.Normalize(question, caseInsensitive: false);

    /// <summary><see cref="QuestionsToAsk"/>, never more than users have to set up.</summary>
    public int EffectiveQuestionsToAsk => Math.Clamp(QuestionsToAsk, 1, Math.Max(1, QuestionsToSet));

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Attribute?.Trim() is { Length: > 0 } attribute && Admin.AdminPolicy.IsReservedFromSecrets(attribute))
        {
            yield return new ValidationResult(
                $"{attribute} can't hold security answers: SHIP reads it to decide what's allowed, or it holds another secret (a password, LAPS, BitLocker or a key).",
                [nameof(Attribute)]);
        }

        if (QuestionsToAsk > QuestionsToSet)
        {
            yield return new ValidationResult("Recovery can't ask more questions than users set up.", [nameof(QuestionsToAsk)]);
        }

        if (MinimumAnswerLength > MaximumAnswerLength)
        {
            yield return new ValidationResult("The shortest answer can't be longer than the longest.", [nameof(MinimumAnswerLength)]);
        }

        if (Enabled && !AllowCustomQuestions && Pool.Count < QuestionsToSet)
        {
            yield return new ValidationResult($"Add at least {QuestionsToSet} questions, or let users write their own.", [nameof(Questions)]);
        }
    }

    /// <summary>The attribute name, when it's one SHIP may send to the directory.</summary>
    public string? ValidAttribute =>
        Attribute?.Trim() is { Length: > 0 and <= 64 } name && char.IsAsciiLetter(name[0]) && name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') ? name : null;
}
