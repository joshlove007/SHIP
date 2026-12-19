using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Portal.Components.Common;

/// <summary>
/// Everything a new-password form checks before it lets someone submit: the domain's rules, SHIP's own rules when the
/// broker has them (<see cref="PasswordPolicy.Quality"/>), what the broker said about a password it refused, and, when the
/// form asks for the password twice, that both entries match. Pages build one and hand it to <see cref="PasswordChecklist"/>.
/// </summary>
/// <param name="Policy">The domain's policy; null when it couldn't be loaded, which keeps the form from submitting.</param>
/// <param name="AccountName">The account the password is for, when known, so the "no username or name" rule applies.</param>
/// <param name="ForSomeoneElse">An admin choosing a password for another user: rules say "their" instead of "your", and SHIP's rules apply as the broker's policy says for admin resets.</param>
/// <param name="Confirm">The second entry; ignored when <see cref="AsksTwice"/> is false.</param>
public sealed record PasswordCheck(
    PasswordPolicy? Policy,
    string? Password,
    string? AccountName = null,
    string? DisplayName = null,
    bool ForSomeoneElse = false,
    string? Confirm = null)
{
    public const string MatchRule = "Both passwords match";

    public bool AsksTwice { get; init; } = true;

    /// <summary>
    /// The broker's answer to a password it didn't accept. Counts only while <see cref="Password"/> is still that password,
    /// and what depended on the names (see <see cref="Names"/>) only while they're still the same.
    /// </summary>
    public PasswordRefusal? Refusal { get; init; }

    /// <summary>
    /// Every name the broker checks the password against, as the page knows them; by default the account name and display
    /// name. Pages that also know a first name and surname add them, so changing any of them retries the password.
    /// </summary>
    public string? Names { get; init; }

    private string CurrentNames => Names ?? $"{AccountName}\n{DisplayName}";

    /// <summary>The broker refused <paramref name="password"/>, chosen for the names this check has now.</summary>
    public PasswordRefusal Refuse(string password, IReadOnlyList<PasswordProblem> problems) => new(password, problems) { Names = CurrentNames };

    /// <summary>The rules whose verdict depends on the names: a password can contain one, and names make it easier to guess.</summary>
    private static bool DependsOnNames(string code) => code is PasswordProblemCodes.AccountName or PasswordProblemCodes.TooWeak;

    /// <summary>SHIP's rules as they apply here: not at all for an admin reset when the policy leaves those alone.</summary>
    private PasswordQualityRules? Quality =>
        Policy?.Quality is { } quality && !(ForSomeoneElse && quality.AdminResets == PasswordRuleMode.Off) ? quality : null;

    /// <summary>An admin reset where SHIP's rules only warn: they're shown, but don't stop the form.</summary>
    public bool QualityWarnsOnly => ForSomeoneElse && Quality?.AdminResets == PasswordRuleMode.Warn;

    public IReadOnlyList<PasswordRuleResult> Rules
    {
        get
        {
            if (Policy is null)
            {
                return [];
            }

            var rules = PasswordRules.Evaluate(Policy with { Quality = Quality }, Password, AccountName, DisplayName, QualityWarnsOnly).ToList();
            if (ForSomeoneElse)
            {
                for (var i = 0; i < rules.Count; i++)
                {
                    rules[i] = rules[i] with { Description = rules[i].Description.Replace("your ", "their ", StringComparison.Ordinal) };
                }
            }

            if (AsksTwice)
            {
                rules.Add(new PasswordRuleResult(MatchRule, !string.IsNullOrEmpty(Password) && Password == Confirm));
            }

            return rules;
        }
    }

    /// <summary>
    /// What the broker refused this password for that the rules above don't already show as unmet: the checks only it can
    /// make (banned words, breaches), or a rule it judged with more than the page knows.
    /// </summary>
    public IReadOnlyList<PasswordProblem> Refused
    {
        get
        {
            if (Refusal is not { } refusal || !string.Equals(refusal.Password, Password, StringComparison.Ordinal))
            {
                return [];
            }

            var unmet = Rules.Where(rule => !rule.IsMet && rule.Code is not null).Select(rule => rule.Code).ToHashSet(StringComparer.Ordinal);
            var sameNames = refusal.Names is null || string.Equals(refusal.Names, CurrentNames, StringComparison.Ordinal);
            return [.. refusal.Problems.Where(problem => !unmet.Contains(problem.Code) && (sameNames || !DependsOnNames(problem.Code)))];
        }
    }

    /// <summary>
    /// The checks only the broker makes, as clauses of the checklist's "When you submit, we also check that it ..." sentence,
    /// mentioned until it has refused the password for one of them.
    /// </summary>
    public IReadOnlyList<string> CheckedOnSubmit
    {
        get
        {
            if (Policy is null || Quality is not { } quality)
            {
                return [];
            }

            var refused = Refused.Select(problem => problem.Code).ToHashSet(StringComparer.Ordinal);
            var notes = new List<string>();
            if (quality.ChecksBannedWords && !refused.Contains(PasswordProblemCodes.BannedWord))
            {
                notes.Add("doesn't use a word your organization blocks");
            }

            if (quality.ChecksBreaches && !refused.Contains(PasswordProblemCodes.Breached) && !refused.Contains(PasswordProblemCodes.BreachCheckUnavailable))
            {
                notes.Add("hasn't appeared in a known data breach");
            }

            return notes;
        }
    }

    /// <summary>How hard the password is to guess, for the strength meter; null until there's a password and a policy.</summary>
    public PasswordStrengthResult? Strength =>
        Policy is null || string.IsNullOrEmpty(Password) ? null : PasswordStrength.Estimate(Password, [AccountName, DisplayName]);

    /// <summary>Never prints the password or its confirmation.</summary>
    public override string ToString() =>
        $"{nameof(PasswordCheck)} {{ AccountName = {AccountName}, ForSomeoneElse = {ForSomeoneElse}, AllMet = {AllMet} }}";

    /// <summary>
    /// Whether a refusal for <paramref name="problem"/> keeps the same password from being sent again. A breach check that
    /// couldn't be done is about the moment, not the password, so it can be tried again.
    /// </summary>
    public static bool Blocks(PasswordProblem problem)
    {
        ArgumentNullException.ThrowIfNull(problem);
        return problem.Code != PasswordProblemCodes.BreachCheckUnavailable;
    }

    /// <summary>
    /// True once the policy is known, a password is entered and every rule is met (rules that only warn aside), and the
    /// broker hasn't already refused this exact password for something about the password itself.
    /// </summary>
    public bool AllMet =>
        Policy is not null && !string.IsNullOrEmpty(Password) && PasswordRules.AllMet(Rules) && (QualityWarnsOnly || !Refused.Any(Blocks));
}

/// <summary>A password the broker didn't accept, and why. Kept by the page so the checklist can say so until the password changes.</summary>
public sealed record PasswordRefusal(string Password, IReadOnlyList<PasswordProblem> Problems)
{
    /// <summary>The names the password was refused for (<see cref="PasswordCheck.Names"/>); null when not known.</summary>
    public string? Names { get; init; }

    public override string ToString() => $"{nameof(PasswordRefusal)} {{ Problems = {string.Join(", ", Problems.Select(problem => problem.Code))} }}";
}
