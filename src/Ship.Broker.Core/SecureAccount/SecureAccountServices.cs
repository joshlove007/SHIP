using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.SecureAccount;

internal static class SecureAccountServices
{
    /// <summary>
    /// "Wasn't me" links. The host may register an <see cref="ISecureLinkKey"/> and a <see cref="SecureLinkStorage"/> so links
    /// survive a restart and stay single-use across one; otherwise both live in memory.
    /// </summary>
    public static IServiceCollection AddSecureAccount(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<SecureAccountPolicy>(policy, SecureAccountPolicy.SectionName);
        services.TryAddSingleton<ISecureLinkKey, EphemeralSecureLinkKey>();
        services.TryAddSingleton(SecureLinkStorage.InMemory);
        services.AddSingleton<SecureLinkUses>();
        services.AddSingleton<SecureAccountLinks>();
        services.AddSingleton<IBrokerOperation, SecureAccountOperation>();
        return services;
    }
}
