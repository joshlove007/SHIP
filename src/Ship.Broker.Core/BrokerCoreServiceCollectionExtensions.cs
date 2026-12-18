using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Passwords;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Registration;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core;

public static class BrokerCoreServiceCollectionExtensions
{
    /// <summary>
    /// Registers the broker's decision logic and every operation. The host supplies the <see cref="IAccountDirectory"/>
    /// and <see cref="IProfileDirectory"/> (Active Directory on a DC, a fake in tests) and, optionally, a real
    /// <see cref="IBrokerMailer"/>.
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

        services.AddSingleton<OneTimeCodeService>();

        // Feature policy sections, one line per feature.
        services.Configure<RegistrationPolicy>(policy.GetSection(RegistrationPolicy.SectionName));
        services.Configure<RecoveryPolicy>(policy.GetSection(RecoveryPolicy.SectionName));

        // Feature services.
        services.AddSingleton<ResetTokenService>();
        services.AddSingleton<RecoveryThrottle>();
        services.AddSingleton<RecoveryCoordinator>();
        services.AddOptions<ProfilePolicy>().Configure(profile => profile.Load(policy.GetSection(ProfilePolicy.SectionName)));
        services.Configure<AdminPolicy>(policy.GetSection(AdminPolicy.SectionName));

        // Operations, one line per feature.
        services.AddSingleton<IBrokerOperation, PingOperation>();
        services.AddSingleton<IBrokerOperation, PasswordSignInOperation>();
        services.AddSingleton<IBrokerOperation, MyProfileOperation>();
        services.AddSingleton<IBrokerOperation, PasswordPolicyOperation>();
        services.AddSingleton<IBrokerOperation, ChangePasswordOperation>();
        services.AddSingleton<RegistrationThrottle>();
        services.AddSingleton<IBrokerOperation, RegistrationSettingsOperation>();
        services.AddSingleton<IBrokerOperation, RegistrationCreateOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryStartOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryVerifyOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryResetOperation>();
        services.AddSingleton<ProfileWriter>();
        services.AddSingleton<IBrokerOperation, ProfileOptionsOperation>();
        services.AddSingleton<IBrokerOperation, ProfileUpdateOperation>();
        services.AddSingleton<IBrokerOperation, ProfilePhotoSetOperation>();
        services.AddSingleton<IBrokerOperation, ProfilePhotoRemoveOperation>();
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
