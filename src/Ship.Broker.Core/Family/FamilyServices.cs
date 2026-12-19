using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Family;

internal static class FamilyServices
{
    /// <summary>
    /// Family accounts: the console's Family page, My family for parents and the scheduler. The host registers an
    /// <see cref="IFamilyDirectory"/>, may register an <see cref="IFamilyStore"/> (otherwise the state is kept in memory), and
    /// runs <see cref="FamilyWorker.RunAsync"/> in the background.
    /// </summary>
    public static IServiceCollection AddFamily(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<FamilyPolicy>(policy, FamilyPolicy.SectionName);
        services.TryAddSingleton<IFamilyStore, InMemoryFamilyStore>();
        services.AddSingleton<FamilySignal>();
        services.AddSingleton<FamilyKids>();
        services.AddSingleton<FamilyGate>();
        services.AddSingleton<FamilyActions>();
        services.AddSingleton<FamilyScheduler>();
        services.AddSingleton<FamilyWorker>();
        services.AddSingleton<IBrokerOperation, FamilyCapabilitiesOperation>();
        services.AddSingleton<IBrokerOperation, FamilyMineOperation>();
        services.AddSingleton<IBrokerOperation, FamilyAdminOverviewOperation>();
        services.AddSingleton<IBrokerOperation, FamilyResetPasswordOperation>();
        services.AddSingleton<IBrokerOperation, FamilyPauseOperation>();
        services.AddSingleton<IBrokerOperation, FamilyExtendOperation>();
        services.AddSingleton<IBrokerOperation, FamilyEndExtensionOperation>();
        services.AddSingleton<IBrokerOperation, FamilySetScheduleOperation>();
        services.AddSingleton<IBrokerOperation, FamilySetParentsOperation>();
        return services;
    }
}
