using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.ImportExport;

internal static class ImportExportServices
{
    /// <summary>
    /// CSV and LDIF exports and CSV imports in the admin console. They use the directory calls the console, object creation
    /// and queries register (<see cref="Queries.IQueryDirectory"/> for searches), and run the console's own operations for every change.
    /// </summary>
    public static IServiceCollection AddImportExport(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<ImportExportPolicy>(policy, ImportExportPolicy.SectionName);
        services.AddSingleton<ImportExportAccess>();
        services.TryAddSingleton(provider => new ExportParts(provider.GetRequiredService<TimeProvider>()));
        services.TryAddSingleton(ImportPreviewLimit.Default);
        services.AddSingleton<ImportRows>();
        services.AddSingleton<ImportPlans>();
        services.AddSingleton<IBrokerOperation, ImportExportOptionsOperation>();
        services.AddSingleton<IBrokerOperation, ExportOperation>();
        services.AddSingleton<IBrokerOperation, ExportNextOperation>();
        services.AddSingleton<IBrokerOperation, ImportPreviewOperation>();
        services.AddSingleton<IBrokerOperation, ImportApplyOperation>();
        services.AddSingleton<IBrokerOperation, ImportFinishOperation>();
        return services;
    }
}
