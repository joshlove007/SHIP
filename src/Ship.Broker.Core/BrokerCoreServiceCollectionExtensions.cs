using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Passwords;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Registration;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core;

public static class BrokerCoreServiceCollectionExtensions
{
    /// <summary>
    /// Registers the broker's decision logic and every operation. The host supplies the directory (Active Directory on a
    /// DC, a fake in tests): an <see cref="IAccountDirectory"/> plus each feature's own interface, such as
    /// <see cref="IRegistrationDirectory"/>. It may also supply a real <see cref="IBrokerMailer"/>.
    /// </summary>
    /// <param name="policy">
    /// The broker's policy (<c>C:\ProgramData\SHIP Broker\policy.json</c> on a DC). Each feature binds its own section
    /// with <see cref="BrokerPolicy.AddBrokerPolicy{TPolicy}"/>.
    /// </param>
    public static IServiceCollection AddShipBrokerCore(this IServiceCollection services, IConfiguration policy, Action<BrokerOperationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var options = new BrokerOperationOptions();
        configure?.Invoke(options);

        services.AddOptions();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IBrokerMailer, UnconfiguredMailer>();
        services.AddSingleton(options);

        // Shared by every feature: routing requests to operations, session tickets and one-time codes.
        services.AddSingleton<IBrokerRequestHandler, BrokerOperationRouter>();
        services.AddSingleton<IBrokerOperation, PingOperation>();
        services.AddSingleton<ITicketKey, EphemeralTicketKey>();
        services.AddSingleton<SessionTicketService>();
        services.AddSingleton<SessionResolver>();
        services.AddSingleton<OneTimeCodeService>();

        // Features, one line each. Each binds its own policy.json section and registers its services and operations.
        services.AddPasswords();
        services.AddRegistration(policy);
        services.AddQuestions(policy);
        services.AddRecovery(policy);
        services.AddProfile(policy);
        services.AddAdmin(policy);
        return services;
    }
}
