using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Observability;

public static class ObservabilityServices
{
    /// <summary>
    /// Sends SHIP's audit events to the forwarder as well: the host adds this provider to its logging, and runs
    /// <see cref="AuditForwarder.RunAsync"/> in the background.
    /// </summary>
    public static AuditForwardingLoggerProvider LoggerProvider(IServiceProvider services) =>
        new(() => services.GetService<AuditForwarder>(), () => services.GetService<Alerts.RecoveryRefusals>());

    /// <summary>
    /// Audit forwarding to syslog and the counts behind the portal's metrics. The host may register an
    /// <see cref="ISyslogTransportFactory"/> (tests answer instead of the network). Counts every email the host's
    /// <see cref="IBrokerMailer"/> sends, so it runs after the mailer is registered.
    /// </summary>
    internal static IServiceCollection AddObservability(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<AuditForwardingPolicy>(policy, AuditForwardingPolicy.SectionName);
        services.TryAddSingleton<ISyslogTransportFactory, SyslogTransportFactory>();
        services.AddSingleton<AuditForwarder>();
        services.AddSingleton<DeliveryCounters>();
        CountMail(services);
        services.AddSingleton<IBrokerOperation, BrokerCountersOperation>();
        services.AddSingleton<ISettingsAction, AuditForwardingTestAction>();
        return services;
    }

    // Wraps whichever mailer is registered now (the host's, or the one that says mail isn't set up).
    private static void CountMail(IServiceCollection services)
    {
        var registered = services.LastOrDefault(service => service.ServiceType == typeof(IBrokerMailer));
        if (registered is null)
        {
            return;
        }

        services.Remove(registered);
        services.AddSingleton<IBrokerMailer>(provider => new CountingMailer(Create(provider, registered), provider.GetRequiredService<DeliveryCounters>()));
    }

    private static IBrokerMailer Create(IServiceProvider provider, ServiceDescriptor registered) =>
        registered.ImplementationInstance as IBrokerMailer
        ?? (registered.ImplementationFactory is { } factory ? (IBrokerMailer)factory(provider)
            : (IBrokerMailer)ActivatorUtilities.CreateInstance(provider, registered.ImplementationType!));
}
