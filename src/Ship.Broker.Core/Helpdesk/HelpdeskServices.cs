using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Helpdesk;

internal static class HelpdeskServices
{
    /// <summary>The helpdesk. The host registers an <see cref="IHelpdeskDirectory"/> next to the admin console's and recovery's directories.</summary>
    public static IServiceCollection AddHelpdesk(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<HelpdeskPolicy>(policy, HelpdeskPolicy.SectionName);
        services.AddSingleton<HelpdeskGate>();
        services.AddSingleton<HelpdeskTargets>();
        services.AddSingleton<HelpdeskVerifications>();
        services.AddSingleton<HelpdeskThrottle>();
        services.AddSingleton<HelpdeskLinks>();
        services.AddSingleton<AdminInvites>();
        services.AddSingleton<IBrokerOperation, AdminInviteOperation>();
        services.AddSingleton<IBrokerOperation, AdminInviteCancelOperation>();
        services.AddSingleton<HelpdeskCards>();
        services.AddSingleton<HelpdeskActions>();
        services.AddSingleton<HelpdeskCallers>();
        services.AddSingleton<HelpdeskPasswordPolicy>();
        services.AddSingleton<HelpdeskFileSecrets>();
        services.AddSingleton<ISettingsCheck, HelpdeskResetMethodCheck>();
        services.AddSingleton<IBrokerOperation, HelpdeskCapabilitiesOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskSearchOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskGetOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskSendCodeOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskCheckCodeOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskCheckAuthenticatorOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskQuestionsOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskCheckAnswersOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskResetPasswordOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskUnlockOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskClearQuestionsOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskResetAuthenticatorOperation>();
        services.AddSingleton<IBrokerOperation, Passkeys.HelpdeskRemovePasskeysOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskPasswordRulesOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskLinkCheckOperation>();
        services.AddSingleton<IBrokerOperation, HelpdeskLinkResetOperation>();
        return services;
    }
}
