using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Mail;

public static class MailServices
{
    /// <summary>
    /// Where the host keeps the SMTP password. Adds the write-only Password setting to Settings and the
    /// <see cref="MailCredentials"/> a mailer asks for the password, which only hands it out for the server it was saved for.
    /// </summary>
    public static IServiceCollection AddMailPasswordStore(this IServiceCollection services, IMailPasswordStore store)
    {
        services.AddSingleton(store);
        services.AddSingleton<MailCredentials>();
        services.AddSingleton<ISettingSecret, MailPasswordSetting>();
        return services;
    }

    /// <summary>The mail settings and the wording of SHIP's emails. The host supplies the <see cref="IBrokerMailer"/> that uses them, and where the password goes.</summary>
    internal static IServiceCollection AddMail(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<MailPolicy>(policy, MailPolicy.SectionName);
        services.AddBrokerPolicy<MailTemplatesPolicy>(policy, MailTemplatesPolicy.SectionName);
        services.AddSingleton<PortalAddress>();
        services.AddSingleton<MailComposer>();
        services.AddSingleton<ISettingsAction, MailTestAction>();
        services.AddSingleton<ISettingsAction, MailTemplateTestAction>();
        services.AddSingleton<ISettingsCheck, MailEndpointCheck>();
        return services;
    }
}