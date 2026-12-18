using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.People;

internal static class PeopleServices
{
    /// <summary>People search. The host registers an <see cref="IPeopleDirectory"/>.</summary>
    public static IServiceCollection AddPeople(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<PeoplePolicy>(policy, PeoplePolicy.SectionName);
        services.AddSingleton<PeopleGate>();
        services.AddSingleton<IBrokerOperation, PeopleOptionsOperation>();
        services.AddSingleton<IBrokerOperation, PeopleSearchOperation>();
        services.AddSingleton<IBrokerOperation, PeopleGetOperation>();
        services.AddSingleton<IBrokerOperation, PeoplePhotoOperation>();
        return services;
    }
}