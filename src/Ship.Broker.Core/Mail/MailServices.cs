using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Mail;

internal static class MailServices
{
    /// <summary>The mail settings. The host supplies the <see cref="IBrokerMailer"/> that uses them, and where the password goes.</summary>
    public static IServiceCollection AddMail(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<MailPolicy>(policy, MailPolicy.SectionName);
        services.AddSingleton<ISettingsAction, MailTestAction>();
        return services;
    }
}
