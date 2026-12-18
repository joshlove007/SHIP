using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core;

public static class BrokerCoreServiceCollectionExtensions
{
    /// <summary>
    /// Registers the broker's decision logic and every operation. The host supplies the <see cref="IAccountDirectory"/>
    /// (Active Directory on a DC, a fake in tests) and, optionally, a real <see cref="IBrokerMailer"/>.
    /// </summary>
    /// <param name="policy">
    /// The broker's policy (from <c>C:\ProgramData\SHIP Broker\policy.json</c> on a DC). Each feature binds its own section,
    /// for example <c>services.Configure&lt;RegistrationPolicy&gt;(policy.GetSection("Registration"))</c>.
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
        services.AddSingleton<ITicketKey, EphemeralTicketKey>();
        services.AddSingleton<SessionTicketService>();
        services.AddSingleton<SignInThrottle>();
        services.AddSingleton<CredentialGate>();
        services.AddSingleton<SessionResolver>();
        services.AddSingleton<IBrokerRequestHandler, BrokerOperationRouter>();

        // Feature policy sections, one line per feature.
        services.Configure<AdminPolicy>(policy.GetSection(AdminPolicy.SectionName));

        // Operations, one line per feature.
        services.AddSingleton<IBrokerOperation, PingOperation>();
        services.AddSingleton<IBrokerOperation, PasswordSignInOperation>();
        services.AddSingleton<IBrokerOperation, MyProfileOperation>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyOperation>();
        services.AddSingleton<IBrokerOperation, ChangePasswordOperation>();
        services.AddShipAdminConsole();
        return services;
    }

    /// <summary>The directory admin console. The host registers an <see cref="IAdminDirectory"/>.</summary>
    private static void AddShipAdminConsole(this IServiceCollection services)
    {
        services.AddSingleton<AdminGate>();
        services.AddSingleton<AdminActions>();
        services.AddSingleton<IBrokerOperation, AdminCapabilitiesOperation>();
        services.AddSingleton<IBrokerOperation, AdminSearchUsersOperation>();
        services.AddSingleton<IBrokerOperation, AdminGetUserOperation>();
        services.AddSingleton<IBrokerOperation, AdminResetPasswordOperation>();
        services.AddSingleton<IBrokerOperation, AdminUnlockOperation>();
        services.AddSingleton<IBrokerOperation, AdminSetEnabledOperation>();
    }
}