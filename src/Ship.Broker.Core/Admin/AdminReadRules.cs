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
    IOptionsMonitor<AdminPolicy> policy,
    IOptionsMonitor<SecurityQuestionsPolicy> questions,
    IOptionsMonitor<AuthenticatorPolicy> authenticators,
    WrittenPolicy written)
{
    /// <summary>As the policy is now; a change saved in Settings applies to the next read.</summary>
    public IReadOnlySet<string> NeverRead
    {
        get
        {
            var set = new HashSet<string>(AdminAttributeRules.NeverRead, StringComparer.OrdinalIgnoreCase);
            // The policy can't hide what decisions rest on (it refuses to), and this never drops them either.
            set.UnionWith(policy.CurrentValue.Hidden.Where(name => !AdminPolicy.DecisionAttributes.Contains(name)));
            // Those sections may not be usable right now (they break their rules); the console doesn't depend on them, so
            // what's written in policy.json names the attribute then. The authenticator attribute counts whether or not
            // authenticators are kept there now: PWM may have left secrets in it.
            foreach (var attribute in new[]
                     {
                         questions.CurrentOrNull()?.Attribute ?? WrittenAttribute(SecurityQuestionsPolicy.SectionName),
                         authenticators.CurrentOrNull()?.Attribute ?? WrittenAttribute(AuthenticatorPolicy.SectionName),
                     })
            {
                if (!string.IsNullOrWhiteSpace(attribute))
                {
                    // Hiding it would drop what the console decides on (protected, critical); read nothing instead.
                    if (AdminPolicy.NotForSecrets.Contains(attribute.Trim()))
                    {
                        throw new InvalidOperationException(
                            $"{attribute.Trim()} is named in {BrokerPolicy.FileName} as where secrets are kept, but SHIP reads it to decide what's allowed, so the console reads nothing.");
                    }

                    set.Add(attribute.Trim());
                }
            }

            return set;
        }
    }

    public IReadOnlySet<string> Hidden => policy.CurrentValue.Hidden;

    // Missing means the default, which NeverRead already has. Written as something other than a name (null, an object or a
    // list), there's no telling which attribute holds the secrets, so nothing is read rather than maybe showing them.
    private string? WrittenAttribute(string section)
    {
        var attribute = written.Setting(section, nameof(AuthenticatorPolicy.Attribute));
        return attribute.Malformed
            ? throw new InvalidOperationException($"{section}:Attribute in {BrokerPolicy.FileName} isn't an attribute name, so the console can't tell which attribute to keep hidden.")
            : attribute.Text;
    }

    /// <summary><paramref name="attributes"/> without the ones never read.</summary>
    public IReadOnlyList<string> Without(IEnumerable<string> attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        var never = NeverRead;
        return [.. attributes.Where(name => !never.Contains(name))];
    }
}
