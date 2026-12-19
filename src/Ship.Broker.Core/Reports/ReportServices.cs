using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Reports;

internal static class ReportServices
{
    /// <summary>The Reports page's enrollment and usage reports. They use the directory and activity log the other features register.</summary>
    public static IServiceCollection AddReports(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<ReportsPolicy>(policy, ReportsPolicy.SectionName);
        services.AddSingleton<ReportActions>();
        services.AddSingleton<IBrokerOperation, EnrollmentReportOperation>();
        services.AddSingleton<IBrokerOperation, UsageReportOperation>();
        return services;
    }
}
