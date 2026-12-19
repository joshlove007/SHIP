using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.RecycleBin;

internal static class RecycleBinServices
{
    /// <summary>The AD Recycle Bin in the console: browsing and restoring deleted objects. The host registers an <see cref="IRecycleBinDirectory"/>.</summary>
    public static IServiceCollection AddRecycleBin(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<RecycleBinPolicy>(policy, RecycleBinPolicy.SectionName);
        services.AddSingleton<RecycleBinActions>();
        services.AddSingleton<RestorePlans>();
        services.AddSingleton<IBrokerOperation, RecycleBinStatusOperation>();
        services.AddSingleton<IBrokerOperation, DeletedObjectSearchOperation>();
        services.AddSingleton<IBrokerOperation, RestorePreviewOperation>();
        services.AddSingleton<IBrokerOperation, RestoreOperation>();
        return services;
    }
}
