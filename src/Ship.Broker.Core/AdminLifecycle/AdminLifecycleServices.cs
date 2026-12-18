using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.AdminLifecycle;

internal static class AdminLifecycleServices
{
    /// <summary>Copying users and renaming, moving and deleting objects in the console. The host registers an <see cref="IAdminLifecycleDirectory"/>.</summary>
    public static IServiceCollection AddAdminLifecycle(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<AdminLifecyclePolicy>(policy, AdminLifecyclePolicy.SectionName);
        services.AddSingleton<AdminLifecycleActions>();
        services.AddSingleton<AdminUserCopies>();
        services.AddSingleton<AdminDeletions>();
        services.AddSingleton<AdminMoves>();
        services.AddSingleton<IBrokerOperation, AdminUpnSuffixesOperation>();
        services.AddSingleton<IBrokerOperation, AdminCopyTemplateOperation>();
        services.AddSingleton<IBrokerOperation, AdminCopyUserOperation>();
        services.AddSingleton<IBrokerOperation, AdminRenameOperation>();
        services.AddSingleton<IBrokerOperation, AdminMoveOperation>();
        services.AddSingleton<IBrokerOperation, AdminDeletePreviewOperation>();
        services.AddSingleton<IBrokerOperation, AdminDeleteOperation>();
        services.AddSingleton<IBrokerOperation, AdminClearProtectionOperation>();
        return services;
    }
}
