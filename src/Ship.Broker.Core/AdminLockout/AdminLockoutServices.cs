using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.AdminLockout;

internal static class AdminLockoutServices
{
    /// <summary>A user's sign-ins on every DC and the lockout source finder in the console. The host registers an <see cref="ISignInActivityDirectory"/>.</summary>
    public static IServiceCollection AddAdminLockout(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<AdminLockoutPolicy>(policy, AdminLockoutPolicy.SectionName);
        services.AddSingleton<AdminLockoutActions>();
        services.AddSingleton<IBrokerOperation, AdminSignInActivityOperation>();
        services.AddSingleton<IBrokerOperation, AdminLockoutSourcesOperation>();
        return services;
    }
}
