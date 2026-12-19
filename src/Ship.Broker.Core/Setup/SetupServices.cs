using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Setup;

internal static class SetupServices
{
    /// <summary>
    /// Finishing setup: choosing the first admin group. It has no policy section of its own (it writes the Admin one, once);
    /// the host supplies an <see cref="ISetupDirectory"/>.
    /// </summary>
    public static IServiceCollection AddSetup(this IServiceCollection services)
    {
        services.AddSingleton<SetupAccess>();
        services.AddSingleton<IBrokerOperation, SetupStatusOperation>();
        services.AddSingleton<IBrokerOperation, SetupGroupSearchOperation>();
        services.AddSingleton<IBrokerOperation, SetupClaimAdminOperation>();
        return services;
    }
}
