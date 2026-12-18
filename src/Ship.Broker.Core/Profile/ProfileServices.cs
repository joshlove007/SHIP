using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Profile;

internal static class ProfileServices
{
    /// <summary>Reading and editing your own profile and photo. The host registers an <see cref="IProfileDirectory"/>.</summary>
    public static IServiceCollection AddProfile(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<ProfilePolicy>(policy, ProfilePolicy.SectionName);
        services.AddSingleton<ProfileWriter>();
        services.AddSingleton<IBrokerOperation, MyProfileOperation>();
        services.AddSingleton<IBrokerOperation, ProfileOptionsOperation>();
        services.AddSingleton<IBrokerOperation, ProfileUpdateOperation>();
        services.AddSingleton<IBrokerOperation, ProfilePhotoSetOperation>();
        services.AddSingleton<IBrokerOperation, ProfilePhotoRemoveOperation>();
        return services;
    }
}
