using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.PasswordQuality;

internal static class PasswordQualityServices
{
    /// <summary>
    /// SHIP's own password rules, checked wherever a new password is chosen. The host may register its own
    /// <see cref="IPwnedPasswordsRange"/> (tests do); otherwise the broker asks Have I Been Pwned itself.
    /// </summary>
    public static IServiceCollection AddPasswordQuality(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<PasswordRulesPolicy>(policy, PasswordRulesPolicy.SectionName);
        services.TryAddSingleton<IPwnedPasswordsRange, PwnedPasswordsApi>();
        services.AddSingleton<BreachedPasswords>();
        services.AddSingleton<PasswordQualityChecker>();
        services.AddSingleton<AdminPasswordScreen>();
        services.AddSingleton<ISettingsAction, BreachCheckTestAction>();
        return services;
    }
}
