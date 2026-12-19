using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// <see cref="AdminImportExportOperations.Options"/>: what export and import offer, for the console's buttons and the Import
/// page. Says "off" rather than failing when the section is off or can't be used, so the console just leaves them out.
/// </summary>
internal sealed class ImportExportOptionsOperation(AdminGate gate, AdminObjects objects, IOptionsMonitor<ImportExportPolicy> policy) : IBrokerOperation
{
    public string Name => AdminImportExportOperations.Options;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var session))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        if (policy.CurrentOrNull() is not { Enabled: true } current)
        {
            return BrokerResponse.Ok(request.Id, new AdminImportExportOptions(false, [], [], 0, 0, false));
        }

        var neverRead = objects.Rules.NeverRead;
        var readOnly = gate.Policy.ReadOnly;
        var attributes = current.AttributeNames.Where(name => ImportExportPolicy.MayImport(name) && !neverRead.Contains(name) && !readOnly.Contains(name) && !ExportAttributes.IsSecretByName(name)).ToList();
        return BrokerResponse.Ok(request.Id, new AdminImportExportOptions(true, [.. current.Kinds.Order()], attributes, current.MaxRows, current.MaxExportRows, current.AllowPasswordColumn));
    }
}
