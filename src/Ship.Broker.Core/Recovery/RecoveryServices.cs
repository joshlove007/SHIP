using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Recovery;

internal static class RecoveryServices
{
    /// <summary>
    /// Forgotten passwords. The host registers an <see cref="IRecoveryDirectory"/> and, for email codes, an
    /// <see cref="IBrokerMailer"/>. Security questions come from <see cref="Questions.QuestionsServices"/>, authenticator apps from
    /// <see cref="Authenticator.AuthenticatorServices"/>.
    /// </summary>
    public static IServiceCollection AddRecovery(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<RecoveryPolicy>(policy, RecoveryPolicy.SectionName);
        services.AddSingleton<RecoveryThrottle>();
        services.AddSingleton<ResetTokenService>();
        services.AddSingleton<RecoveryCoordinator>();
        services.AddSingleton<RecoveryProfiles>();
        services.AddSingleton<RecoveryProgress>();
        services.AddSingleton<RecoveryFlow>();
        services.AddSingleton<RecoveryGrantGate>();
        services.AddSingleton<IBrokerOperation, RecoveryStartOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryVerifyOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryQuestionsOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryAnswerOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryAuthenticatorOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryResetOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryUnlockOperation>();
        services.AddSingleton<IBrokerOperation, RecoveryUsernameOperation>();
        services.AddSingleton<ISettingsAction, RecoveryProfileCheckAction>();
        services.AddSingleton<ISettingsCheck, RecoveryProfileGroupCheck>();
        services.AddSingleton<RecoverySetupList>();
        services.AddSingleton<RecoverySetup>();
        services.AddSingleton<IBrokerOperation, RecoverySetupStatusOperation>();
        services.AddSingleton<IBrokerOperation, RecoverySetupSkipOperation>();
        services.AddSingleton<IBrokerOperation, RecoverySetupConfirmOperation>();
        return services;
    }
}
