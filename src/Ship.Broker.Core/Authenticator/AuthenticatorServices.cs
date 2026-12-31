using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Authenticator;

internal static class AuthenticatorServices
{
    /// <summary>
    /// Authenticator apps: setting one up, the second step of signing in, and (through recovery profiles) password recovery.
    /// The host registers an <see cref="IAuthenticatorDirectory"/> and, to keep authenticators working across restarts, an
    /// <see cref="IAuthenticatorKey"/>; it may add an <see cref="IAuthenticatorStore"/> for <see cref="AuthenticatorStorage.BrokerFiles"/>.
    /// </summary>
    public static IServiceCollection AddAuthenticator(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<AuthenticatorPolicy>(policy, AuthenticatorPolicy.SectionName);
        services.TryAddSingleton<IAuthenticatorKey, EphemeralAuthenticatorKey>();
        services.AddSingleton<IAuthenticatorStore, DirectoryAuthenticatorStore>();
        services.AddSingleton<AuthenticatorReplay>();
        services.AddSingleton<AuthenticatorThrottle>();
        services.AddSingleton<Authenticators>();
        services.AddSingleton<AuthenticatorRequirement>();
        services.AddSingleton<AuthenticatorGate>();
        services.AddSingleton<PendingSetups>();
        services.AddSingleton<SignInChallenges>();
        // The hosts register a file first; without one they last as long as the broker.
        services.TryAddSingleton(new InviteEnrollmentStore(new InMemoryReminderStateStore()));
        services.AddSingleton<InviteEnrollments>();
        services.AddSingleton<SignInSecondStep>();
        services.AddSingleton<IBrokerOperation, AuthenticatorMineOperation>();
        services.AddSingleton<IBrokerOperation, AuthenticatorBeginSetupOperation>();
        services.AddSingleton<IBrokerOperation, AuthenticatorConfirmSetupOperation>();
        services.AddSingleton<IBrokerOperation, AuthenticatorNewRecoveryCodesOperation>();
        services.AddSingleton<IBrokerOperation, AuthenticatorRemoveOperation>();
        services.AddSingleton<IBrokerOperation, AuthenticatorSignInVerifyOperation>();
        services.AddSingleton<IBrokerOperation, AuthenticatorSignInSetupOperation>();
        services.AddSingleton<IBrokerOperation, AuthenticatorStepUpOperation>();
        services.AddSingleton<ISettingsAction, AuthenticatorKeyAction>();
        services.AddSingleton<AuthenticatorKeyCheck>();
        services.AddSingleton<ISettingsNotice>(provider => provider.GetRequiredService<AuthenticatorKeyCheck>());
        return services;
    }
}
