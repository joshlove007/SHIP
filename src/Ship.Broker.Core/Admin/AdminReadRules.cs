using Microsoft.Extensions.Options;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Questions;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The attributes the console never asks the directory for: secrets (<see cref="AdminAttributeRules.NeverRead"/>), the
/// attributes holding security answers and authenticator secrets (whatever the policy names them), and what the policy hides. Every read of groups, computers, OUs and the attribute
/// sheet goes through <see cref="Without"/>, so these values never reach the broker's memory.
/// </summary>
public sealed class AdminReadRules(
    IOptionsMonitor<AdminPolicy> policy, IOptionsMonitor<SecurityQuestionsPolicy> questions, IOptionsMonitor<AuthenticatorPolicy> authenticators)
{
    /// <summary>As the policy is now; a change saved in Settings applies to the next read.</summary>
    public IReadOnlySet<string> NeverRead
    {
        get
        {
            var set = new HashSet<string>(AdminAttributeRules.NeverRead, StringComparer.OrdinalIgnoreCase);
            // The policy can't hide what decisions rest on (it refuses to), and this never drops them either.
            set.UnionWith(policy.CurrentValue.Hidden.Where(name => !AdminPolicy.DecisionAttributes.Contains(name)));
            if (!string.IsNullOrWhiteSpace(questions.CurrentValue.Attribute))
            {
                set.Add(questions.CurrentValue.Attribute.Trim());
            }

            // Whether or not authenticators are kept there now: PWM may have left secrets in it.
            if (!string.IsNullOrWhiteSpace(authenticators.CurrentValue.Attribute))
            {
                set.Add(authenticators.CurrentValue.Attribute.Trim());
            }

            return set;
        }
    }

    public IReadOnlySet<string> Hidden => policy.CurrentValue.Hidden;

    /// <summary><paramref name="attributes"/> without the ones never read.</summary>
    public IReadOnlyList<string> Without(IEnumerable<string> attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        var never = NeverRead;
        return [.. attributes.Where(name => !never.Contains(name))];
    }
}
