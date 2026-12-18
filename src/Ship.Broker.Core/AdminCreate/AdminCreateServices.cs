using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.AdminCreate;

internal static class AdminCreateServices
{
    /// <summary>Creating objects in the directory admin console, and its templates. The host registers an <see cref="IAdminCreateDirectory"/>.</summary>
    public static IServiceCollection AddAdminCreate(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<AdminTemplatesPolicy>(policy, AdminTemplatesPolicy.SectionName);
        services.AddSingleton<AdminTemplates>();
        services.AddSingleton<AdminObjectCreation>();
        services.AddSingleton<IBrokerOperation, AdminCreateOptionsOperation>();
        services.AddSingleton<IBrokerOperation, AdminNameCheckOperation>();
        services.AddSingleton<IBrokerOperation, AdminCreateOperation>();
        services.AddSingleton<ISettingsCheck, AdminTemplatesCheck>();
        return services;
    }
}
