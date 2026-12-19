using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Queries;

internal static class QueryServices
{
    /// <summary>
    /// Saved queries and bulk actions in the admin console. The host registers an <see cref="IQueryDirectory"/>, and may
    /// register an <see cref="ISavedQueryStore"/> (otherwise saved queries are kept in memory) and an
    /// <see cref="ILapsPasswordExpiry"/>.
    /// </summary>
    public static IServiceCollection AddQueries(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<QueriesPolicy>(policy, QueriesPolicy.SectionName);
        services.TryAddSingleton<ISavedQueryStore, InMemorySavedQueryStore>();
        services.AddSingleton<QueryAccess>();
        services.AddSingleton<SavedQueries>();
        services.AddSingleton<CustomQueries>();
        services.AddSingleton<QueryRunner>();
        services.TryAddSingleton(provider => new QueryExports(provider.GetRequiredService<TimeProvider>()));
        services.AddSingleton<BulkActions>();
        services.AddSingleton<BulkPlans>();
        services.AddSingleton<QueryCatalog>();
        services.AddSingleton<IBrokerOperation, QueryCatalogOperation>();
        services.AddSingleton<IBrokerOperation, QueryRunOperation>();
        services.AddSingleton<IBrokerOperation, QueryExportOperation>();
        services.AddSingleton<IBrokerOperation, QueryExportNextOperation>();
        services.AddSingleton<IBrokerOperation, QueryGetOperation>();
        services.AddSingleton<IBrokerOperation, QuerySaveOperation>();
        services.AddSingleton<IBrokerOperation, QueryDeleteOperation>();
        services.AddSingleton<IBrokerOperation, BulkPreviewOperation>();
        services.AddSingleton<IBrokerOperation, BulkApplyOperation>();
        services.AddSingleton<IBrokerOperation, BulkFinishOperation>();
        return services;
    }
}
