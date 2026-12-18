using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core;

public static class BrokerCoreServiceCollectionExtensions
{
    /// <summary>
    /// Registers the broker's decision logic and every operation. The host supplies the <see cref="IAccountDirectory"/>
    /// (Active Directory on a DC, a fake in tests). New features add their operations and services here.
    /// </summary>
    public static IServiceCollection AddShipBrokerCore(this IServiceCollection services, Action<BrokerOperationOptions>? configure = null)
    {
        var options = new BrokerOperationOptions();
        configure?.Invoke(options);

        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(options);
        services.AddSingleton<ITicketKey, EphemeralTicketKey>();
        services.AddSingleton<SessionTicketService>();
        services.AddSingleton<SignInThrottle>();
        services.AddSingleton<CredentialGate>();
        services.AddSingleton<SessionResolver>();
        services.AddSingleton<IBrokerRequestHandler, BrokerOperationRouter>();

        // Operations, one line per feature.
        services.AddSingleton<IBrokerOperation, PingOperation>();
        services.AddSingleton<IBrokerOperation, PasswordSignInOperation>();
        services.AddSingleton<IBrokerOperation, MyProfileOperation>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyOperation>();
        services.AddSingleton<IBrokerOperation, ChangePasswordOperation>();
        return services;
    }
}