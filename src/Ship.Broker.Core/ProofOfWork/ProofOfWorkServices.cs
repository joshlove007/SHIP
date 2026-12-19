using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.ProofOfWork;

internal static class ProofOfWorkServices
{
    /// <summary>The bot check's settings. The portal does the checking.</summary>
    public static IServiceCollection AddProofOfWork(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<ProofOfWorkPolicy>(policy, ProofOfWorkPolicy.SectionName);
        services.AddSingleton<IBrokerOperation, ProofOfWorkSettingsOperation>();
        return services;
    }
}
