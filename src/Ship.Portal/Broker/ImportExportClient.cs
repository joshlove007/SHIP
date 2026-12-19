using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Broker;

/// <summary>
/// Calls for CSV and LDIF exports and CSV imports in the admin console. The portal only names what to export and sends the
/// mapped rows; the broker reads and checks every object, and applies an import only after its own preview.
/// </summary>
internal sealed class ImportExportClient(BrokerClient broker, ClientAddress address)
{
    /// <summary>Exports read every object, previews check every row, and applying creates accounts, so they get longer than the usual 30 seconds.</summary>
    private static readonly TimeSpan LongCall = TimeSpan.FromMinutes(3);

    public Task<BrokerResult<AdminImportExportOptions>> GetOptionsAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminImportExportOptions>(AdminImportExportOperations.Options, ShipClaims.ToSessionRequest(user, address), cancellationToken);

    /// <summary>The first part of an export; <see cref="ExportNextAsync"/> fetches the rest.</summary>
    public Task<BrokerResult<AdminExportPage>> ExportAsync(ClaimsPrincipal user, ExportSpec spec, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(spec);
        var session = ShipClaims.ToSessionRequest(user, address);
        return broker.CallAsync<AdminExportPage>(AdminImportExportOperations.Export,
            new AdminExportRequest(session, spec.Attributes, spec.Format, spec.List, spec.List is null ? null : spec.Search,
                spec.Query?.Query, spec.Query?.Parameters, spec.Query?.Custom),
            cancellationToken, LongCall);
    }

    public Task<BrokerResult<AdminExportPage>> ExportNextAsync(ClaimsPrincipal user, Guid export, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminExportPage>(AdminImportExportOperations.ExportNext, new AdminExportNextRequest(ShipClaims.ToSessionRequest(user, address), export), cancellationToken, LongCall);

    public Task<BrokerResult<AdminImportPlan>> PreviewAsync(ClaimsPrincipal user, ImportSpec spec, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(spec);
        return broker.CallAsync<AdminImportPlan>(AdminImportExportOperations.Preview,
            new AdminImportPreviewRequest(ShipClaims.ToSessionRequest(user, address), spec.Mode, spec.Rows, spec.Match, spec.Parent?.ToString("D"), spec.Template,
                spec.PasswordsFromFile, spec.ClearEmptyValues),
            cancellationToken, LongCall);
    }

    public Task<BrokerResult<AdminImportApplyResult>> ApplyAsync(ClaimsPrincipal user, Guid plan, IReadOnlyList<AdminImportApplyRow> rows, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminImportApplyResult>(AdminImportExportOperations.Apply, new AdminImportApplyRequest(ShipClaims.ToSessionRequest(user, address), plan, rows), cancellationToken, LongCall);

    public Task<BrokerResult<AdminImportSummary>> FinishAsync(ClaimsPrincipal user, Guid plan, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminImportSummary>(AdminImportExportOperations.Finish, new AdminImportFinishRequest(ShipClaims.ToSessionRequest(user, address), plan), cancellationToken);
}

/// <summary>What to export: a list (with its search) or a query, the attributes, and the file format.</summary>
public sealed record ExportSpec(AdminObjectFilter? List, string? Search, QuerySpec? Query, IReadOnlyList<string> Attributes, AdminExportFormat Format);

/// <summary>An import as the Import page sends it for a preview.</summary>
public sealed record ImportSpec(
    AdminImportMode Mode,
    IReadOnlyList<AdminImportRow> Rows,
    AdminImportMatch Match,
    Guid? Parent,
    string? Template,
    bool PasswordsFromFile,
    bool ClearEmptyValues)
{
    public override string ToString() => $"{nameof(ImportSpec)} {{ Mode = {Mode}, Rows = {Rows.Count}, Match = {Match}, Parent = {Parent}, Template = {Template} }}";
}
