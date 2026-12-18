using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Passwords;

internal static class PasswordServices
{
    /// <summary>
    /// Sign-in with a password, password changes and the domain's password rules. Uses <see cref="IAccountDirectory"/>;
    /// there is no policy section.
    /// </summary>
    public static IServiceCollection AddPasswords(this IServiceCollection services)
    {
        services.AddSingleton<SignInThrottle>();
        services.AddSingleton<CredentialGate>();
        services.AddSingleton<IBrokerOperation, PasswordSignInOperation>();
        services.AddSingleton<IBrokerOperation, ChangePasswordOperation>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyOperation>();
        return services;
    }
}
