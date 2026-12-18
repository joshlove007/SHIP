using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.AdminDelegation;

internal static class AdminDelegationServices
{
    /// <summary>The Permissions tab and the Delegate control wizard. The host registers an <see cref="IAdminDelegationDirectory"/>.</summary>
    public static IServiceCollection AddAdminDelegation(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<AdminDelegationPolicy>(policy, AdminDelegationPolicy.SectionName);
        services.AddSingleton<AccessNameCache>();
        services.AddSingleton<AdminDelegationActions>();
        services.AddSingleton<AdminDelegationPlanner>();
        services.AddSingleton<IBrokerOperation, AdminPermissionsOperation>();
        services.AddSingleton<IBrokerOperation, AdminEffectiveAccessOperation>();
        services.AddSingleton<IBrokerOperation, AdminDelegationOptionsOperation>();
        services.AddSingleton<IBrokerOperation, AdminDelegationPreviewOperation>();
        services.AddSingleton<IBrokerOperation, AdminDelegationApplyOperation>();
        services.AddSingleton<IBrokerOperation, AdminDelegationRemoveOperation>();
        return services;
    }
}
