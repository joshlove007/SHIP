using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Entra;

internal static class EntraSignInServices
{
    /// <summary>
    /// Sign in with Microsoft Entra ID. The host registers an <see cref="IEntraDirectory"/>; it may also register its own
    /// <see cref="IEntraMetadata"/> (tests do), otherwise the keys are fetched from Microsoft.
    /// </summary>
    public static IServiceCollection AddEntraSignIn(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<EntraSignInPolicy>(policy, EntraSignInPolicy.SectionName);
        services.TryAddSingleton<IEntraMetadata, EntraMetadata>();
        services.AddSingleton<EntraSignInTimeStatus>();
        services.AddSingleton<EntraTokenReplayCache>();
        services.AddSingleton<EntraTokenValidator>();
        services.AddSingleton<IBrokerOperation, EntraSettingsOperation>();
        services.AddSingleton<IBrokerOperation, EntraSignInOperation>();
        return services;
    }
}
