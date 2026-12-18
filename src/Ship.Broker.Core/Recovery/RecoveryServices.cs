using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Recovery;

internal static class RecoveryServices
{
    /// <summary>Forgotten passwords. The host registers an <see cref="IRecoveryDirectory"/> and, to turn it on, an <see cref="IBrokerMailer"/>.</summary>
    public static IServiceCollection AddRecovery(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<RecoveryPolicy>(policy, RecoveryPolicy.SectionName);
        services.AddSingleton<RecoveryThrottle>();
        services.AddSingleton<ResetTokenService>();
        services.AddSingleton<RecoveryCoordinator>();
        services.AddSingleton<IBrokerOperation, RecoveryStartOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryVerifyOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryResetOperation>();
        return services;
    }
}
