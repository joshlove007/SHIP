using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.AppTiles;

internal static class AppTilesServices
{
    /// <summary>App tiles on Home, and the apps that use the same password. Membership is checked through <see cref="Admin.IAdminDirectory"/>.</summary>
    public static IServiceCollection AddAppTiles(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<AppTilesPolicy>(policy, AppTilesPolicy.SectionName);
        services.AddSingleton<AppTileVisibility>();
        services.AddSingleton<PasswordApps>();
        services.AddSingleton<IBrokerOperation, AppTilesMineOperation>();
        services.AddSingleton<IBrokerOperation, AppTilesOfUserOperation>();
        return services;
    }
}
