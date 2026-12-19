using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Broker;

/// <summary>
/// Calls for saved queries and bulk actions in the admin console. The portal names a query by its ID or sends a builder
/// definition; the broker builds every filter and checks every object itself.
/// </summary>
internal sealed class QueriesClient(BrokerClient broker, ClientAddress address)
{
    /// <summary>Exports and "select all" read every result, and previews read every object, so they get longer than the usual 30 seconds.</summary>
    private static readonly TimeSpan LongCall = TimeSpan.FromMinutes(2);

    public Task<BrokerResult<AdminQueryCatalog>> GetCatalogAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminQueryCatalog>(AdminQueryOperations.Catalog, ShipClaims.ToSessionRequest(user, address), cancellationToken);

    public Task<BrokerResult<AdminQueryResult>> RunAsync(ClaimsPrincipal user, QuerySpec spec, int page, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminQueryResult>(AdminQueryOperations.Run, Request(user, spec, page, all: false), cancellationToken);

    /// <summary>Every result (up to the most a bulk action changes, without the query's columns), for selecting them all.</summary>
    public Task<BrokerResult<AdminQueryResult>> RunAllAsync(ClaimsPrincipal user, QuerySpec spec, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminQueryResult>(AdminQueryOperations.Run, Request(user, spec, 0, all: true), cancellationToken, LongCall);

    /// <summary>The first part of every result, for a CSV download; <see cref="ExportNextAsync"/> fetches the rest.</summary>
    public Task<BrokerResult<AdminQueryExportPage>> ExportAsync(ClaimsPrincipal user, QuerySpec spec, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminQueryExportPage>(AdminQueryOperations.Export, Request(user, spec, 0, all: true), cancellationToken, LongCall);

    public Task<BrokerResult<AdminQueryExportPage>> ExportNextAsync(ClaimsPrincipal user, Guid export, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminQueryExportPage>(AdminQueryOperations.ExportNext, new AdminQueryExportNextRequest(ShipClaims.ToSessionRequest(user, address), export), cancellationToken);

    /// <summary>A saved query with its definition (the catalog lists them without).</summary>
    public Task<BrokerResult<AdminSavedQuery>> GetAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminSavedQuery>(AdminQueryOperations.Get, new AdminQueryGetRequest(ShipClaims.ToSessionRequest(user, address), id), cancellationToken);

    public Task<BrokerResult<AdminSavedQuery>> SaveAsync(
        ClaimsPrincipal user, Guid? id, string name, string? description, bool shared, AdminCustomQuery definition, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminSavedQuery>(AdminQueryOperations.Save,
            new AdminQuerySaveRequest(ShipClaims.ToSessionRequest(user, address), id, name, description, shared, definition), cancellationToken);

    public Task<BrokerResult<AdminQueryCatalog>> DeleteAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminQueryCatalog>(AdminQueryOperations.Delete, new AdminQueryDeleteRequest(ShipClaims.ToSessionRequest(user, address), id), cancellationToken);

    public Task<BrokerResult<AdminBulkPlan>> PreviewAsync(
        ClaimsPrincipal user, AdminBulkAction action, IEnumerable<Guid> targets, Guid? group, Guid? container, string? attribute, string? value,
        CancellationToken cancellationToken) =>
        broker.CallAsync<AdminBulkPlan>(AdminQueryOperations.BulkPreview,
            new AdminBulkPreviewRequest(ShipClaims.ToSessionRequest(user, address), action, [.. targets.Select(id => id.ToString("D"))],
                group?.ToString("D"), container?.ToString("D"), attribute, value),
            cancellationToken, LongCall);

    public Task<BrokerResult<AdminBulkApplyResult>> ApplyAsync(ClaimsPrincipal user, Guid plan, IReadOnlyList<Guid> targets, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminBulkApplyResult>(AdminQueryOperations.BulkApply, new AdminBulkApplyRequest(ShipClaims.ToSessionRequest(user, address), plan, targets), cancellationToken, LongCall);

    public Task<BrokerResult<AdminBulkSummary>> FinishAsync(ClaimsPrincipal user, Guid plan, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminBulkSummary>(AdminQueryOperations.BulkFinish, new AdminBulkFinishRequest(ShipClaims.ToSessionRequest(user, address), plan), cancellationToken);

    private AdminQueryRunRequest Request(ClaimsPrincipal user, QuerySpec spec, int page, bool all) =>
        new(ShipClaims.ToSessionRequest(user, address), spec.Query, spec.Parameters, spec.Custom, page, AdminQueryRunRequest.DefaultPageSize, all);
}

/// <summary>Which query to run: a built-in one with its parameters, a saved one, or a definition from the builder.</summary>
public sealed record QuerySpec(string? Query, IReadOnlyDictionary<string, string>? Parameters, AdminCustomQuery? Custom)
{
    public static QuerySpec BuiltIn(string id, IReadOnlyDictionary<string, string> parameters) => new(id, parameters, null);

    public static QuerySpec Saved(Guid id) => new(id.ToString("D"), null, null);

    public static QuerySpec Builder(AdminCustomQuery definition) => new(null, null, definition);

    /// <summary>Tells two specs apart, so a page can drop results for one it has moved on from.</summary>
    public string Key => Custom is { } custom
        ? System.Text.Json.JsonSerializer.Serialize(custom, ChannelProtocol.JsonOptions)
        : $"{Query}\n{string.Join("\n", (Parameters ?? new Dictionary<string, string>()).OrderBy(pair => pair.Key, StringComparer.Ordinal).Select(pair => $"{pair.Key}={pair.Value}"))}";
}
