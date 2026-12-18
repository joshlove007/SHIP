using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.ContactVerification;

internal static class ContactVerificationServices
{
    /// <summary>
    /// Confirming a new recovery email with a code, in My profile and in self-registration. The settings live in those
    /// features' sections (<c>Profile:VerifyRecoveryEmail</c>, <c>Registration:VerifyRecoveryEmail</c>).
    /// </summary>
    public static IServiceCollection AddContactVerification(this IServiceCollection services)
    {
        services.AddSingleton<ContactCodeThrottle>();
        services.AddSingleton<RegistrationEmailProofs>();
        services.AddSingleton<RegistrationEmailGate>();
        services.AddSingleton<RecoveryEmailNotice>();
        services.AddSingleton<IBrokerOperation, ProfileContactCodeOperation>();
        services.AddSingleton<IBrokerOperation, ProfileContactConfirmOperation>();
        services.AddSingleton<IBrokerOperation, RegistrationContactCodeOperation>();
        services.AddSingleton<IBrokerOperation, RegistrationContactConfirmOperation>();
        return services;
    }
}
