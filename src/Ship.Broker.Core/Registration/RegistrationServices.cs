using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Registration;

internal static class RegistrationServices
{
    /// <summary>Self-registration. The host registers an <see cref="IRegistrationDirectory"/>.</summary>
    public static IServiceCollection AddRegistration(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<RegistrationPolicy>(policy, RegistrationPolicy.SectionName);
        services.AddSingleton<RegistrationThrottle>();
        services.AddSingleton<IBrokerOperation, RegistrationSettingsOperation>();
        services.AddSingleton<IBrokerOperation, RegistrationCreateOperation>();
        services.AddSingleton<RegistrationMail>();
        services.AddSingleton<PendingApprovalMark>();
        services.AddSingleton<IBrokerOperation, PendingRegistrationsListOperation>();
        services.AddSingleton<IBrokerOperation, PendingRegistrationDecideOperation>();
        return services;
    }
}
