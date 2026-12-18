using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Portal.Components.Common;

/// <summary>
/// Everything a new-password form checks before it lets someone submit: the domain's rules and, when the form asks for
/// the password twice, that both entries match. Pages build one and hand it to <see cref="PasswordChecklist"/>.
/// </summary>
/// <param name="Policy">The domain's policy; null when it couldn't be loaded, which keeps the form from submitting.</param>
/// <param name="AccountName">The account the password is for, when known, so the "no username or name" rule applies.</param>
/// <param name="ForSomeoneElse">An admin choosing a password for another user: rules say "their" instead of "your".</param>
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

    public IReadOnlyList<PasswordRuleResult> Rules
    {
        get
        {
            if (Policy is null)
            {
                return [];
            }

            var rules = PasswordRules.Evaluate(Policy, Password, AccountName, DisplayName).ToList();
            if (ForSomeoneElse)
            {
                for (var i = 0; i < rules.Count; i++)
                {
                    rules[i] = rules[i] with
                    {
                        Description = rules[i].Description.Replace("your username or parts of your name", "their username or parts of their name", StringComparison.Ordinal),
                    };
                }
            }

            if (AsksTwice)
            {
                rules.Add(new PasswordRuleResult(MatchRule, !string.IsNullOrEmpty(Password) && Password == Confirm));
            }

            return rules;
        }
    }

    /// <summary>Never prints the password or its confirmation.</summary>
    public override string ToString() =>
        $"{nameof(PasswordCheck)} {{ AccountName = {AccountName}, ForSomeoneElse = {ForSomeoneElse}, AllMet = {AllMet} }}";

    /// <summary>True once the policy is known, a password is entered and every rule is met.</summary>
    public bool AllMet => Policy is not null && !string.IsNullOrEmpty(Password) && PasswordRules.AllMet(Rules);
}
