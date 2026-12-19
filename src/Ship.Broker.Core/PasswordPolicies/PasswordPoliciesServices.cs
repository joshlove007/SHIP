using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.PasswordPolicies;

internal static class PasswordPoliciesServices
{
    /// <summary>Fine-grained password policies in the console, and people's own rules. The host registers an <see cref="IPasswordPolicyDirectory"/>.</summary>
    public static IServiceCollection AddPasswordPolicies(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<PasswordPoliciesPolicy>(policy, PasswordPoliciesPolicy.SectionName);
        services.AddSingleton<PasswordSettingsObjects>();
        services.AddSingleton<PasswordPolicySelfGuard>();
        services.AddSingleton<ResultantPasswordRules>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyListOperation>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyGetOperation>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyCreateOperation>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyChangeOperation>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyDeleteOperation>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyAppliesToOperation>();
        services.AddSingleton<IBrokerOperation, OwnPasswordPolicyOperation>();
        return services;
    }
}
