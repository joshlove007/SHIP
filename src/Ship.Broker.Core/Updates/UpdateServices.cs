using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Updates;

public static class UpdateServices
{
    /// <summary>
    /// Updating the broker from the portal, for a host that registers an <see cref="IUpdateInstaller"/> and an
    /// <see cref="IUpdateStateStore"/>, and runs <see cref="UpdateCheckWorker.RunAsync"/> in the background.
    /// </summary>
    public static IServiceCollection AddBrokerUpdates(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<BrokerUpdatePolicy>(policy, BrokerUpdatePolicy.SectionName);
        services.TryAddSingleton<ReleaseVerifier>(_ => new ReleaseVerifier());
        services.TryAddSingleton<ReleaseDownloader>(_ => new ReleaseDownloader());
        services.TryAddSingleton<ReleaseFetcher>(provider => new ReleaseFetcher(provider.GetRequiredService<ReleaseDownloader>(), provider.GetRequiredService<ReleaseVerifier>()));
        services.AddSingleton<BrokerUpdates>();
        services.AddSingleton<UpdateCheckWorker>();
        services.AddSingleton<IBrokerOperation, BrokerUpdateOperation>();
        services.AddSingleton<IBrokerOperation, BrokerUpdateStatusOperation>();
        return services;
    }
}
