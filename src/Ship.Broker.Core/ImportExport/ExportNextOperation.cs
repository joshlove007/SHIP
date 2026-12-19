using System.Globalization;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary><see cref="AdminImportExportOperations.ExportNext"/>: the next part of an export the same admin started.</summary>
internal sealed class ExportNextOperation(ImportExportAccess access, ExportParts parts) : IBrokerOperation
{
    public string Name => AdminImportExportOperations.ExportNext;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminExportNextRequest>(request, out var input) || input.Export == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, _, refusal) = await access.EnterAsync(request, input.Session, ImportExportAccess.Need.Export, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        return parts.Next(admin!.Account.Sid, input.Export) is { } page
            ? BrokerResponse.Ok(request.Id, page)
            : access.Refuse(request, admin, AdminImportExportErrorCodes.ExportExpired, "This download took too long and the rest of it is gone. Download it again.",
                $"no open export {input.Export.ToString("D", CultureInfo.InvariantCulture)} of this admin");
    }
}
