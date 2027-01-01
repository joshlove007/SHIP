using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;
using Ship.WebAuthn;

namespace Ship.Broker.Core.Passkeys;

internal static class PasskeyServices
{
    /// <summary>
    /// Passkeys: adding, listing and removing them in My profile. The host registers an <see cref="IPasskeyStore"/> first;
    /// without one they last as long as the broker.
    /// </summary>
    public static IServiceCollection AddPasskeys(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<PasskeyPolicy>(policy, PasskeyPolicy.SectionName);
        services.TryAddSingleton<IPasskeyStore, InMemoryPasskeyStore>();
        services.AddSingleton<Passkeys>();
        services.AddSingleton<PendingPasskeys>();
        services.AddSingleton<IBrokerOperation, PasskeyMineOperation>();
        services.AddSingleton<IBrokerOperation, PasskeyBeginAddOperation>();
        services.AddSingleton<IBrokerOperation, PasskeyCompleteAddOperation>();
        services.AddSingleton<IBrokerOperation, PasskeyRemoveOperation>();
        services.AddSingleton<IBrokerOperation, PasskeySignInBeginOperation>();
        services.AddSingleton<IBrokerOperation, PasskeySignInVerifyOperation>();
        return services;
    }
}
