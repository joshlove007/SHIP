using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.History;

internal static class HistoryServices
{
    /// <summary>
    /// Attribute history and the activity log in the admin console. The host may register an <see cref="IAuditLogReader"/>
    /// (the broker reads its Application log events); without one the activity log is refused.
    /// </summary>
    public static IServiceCollection AddHistory(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<HistoryPolicy>(policy, HistoryPolicy.SectionName);
        services.TryAddSingleton<IAuditLogReader, UnavailableAuditLog>();
        services.AddSingleton<HistoryAccess>();
        services.AddSingleton<AttributeHistory>();
        services.AddSingleton<ActivityLog>();
        services.AddSingleton<ActivityRunner>();
        services.AddSingleton<IBrokerOperation, AttributeHistoryOperation>();
        services.AddSingleton<IBrokerOperation, ActivitySearchOperation>();
        services.AddSingleton<IBrokerOperation, ActivityExportOperation>();
        return services;
    }
}
