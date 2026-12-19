using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Hygiene;

internal static class HygieneServices
{
    /// <summary>
    /// Stale account cleanup: the Stale accounts page and scheduled runs. The host registers an <see cref="ICleanupDirectory"/>,
    /// may register an <see cref="ICleanupStore"/> (otherwise the state and reports are kept in memory), and runs
    /// <see cref="CleanupWorker.RunAsync"/> in the background for scheduled runs.
    /// </summary>
    public static IServiceCollection AddHygiene(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<CleanupPolicy>(policy, CleanupPolicy.SectionName);
        services.TryAddSingleton<ICleanupStore, InMemoryCleanupStore>();
        services.AddSingleton<ExactSignIns>();
        services.AddSingleton<StaleActions>();
        services.AddSingleton<CleanupRuns>();
        services.AddSingleton<CleanupWorker>();
        services.AddSingleton<CleanupReportOperations>();
        services.AddSingleton<IBrokerOperation, StaleListOperation>();
        services.AddSingleton<IBrokerOperation, CleanupRunsOperation>();
        services.AddSingleton<IBrokerOperation, CleanupRunOperation>();
        services.AddSingleton<ISettingsAction, CleanupRunAction>();
        services.AddSingleton<ISettingsCheck, CleanupSettingsCheck>();
        return services;
    }
}
