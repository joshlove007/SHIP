using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// The front door of every import and export request: the admin console's own check (<see cref="AdminGate"/>), the directory
/// connection offering objects at all (not in direct LDAP mode), and the <see cref="ImportExportPolicy"/>. An ImportExport
/// section the broker can't use refuses every import and export request (event 2006) on purpose; nothing else depends on it.
/// </summary>
internal sealed partial class ImportExportAccess(AdminGate gate, AdminObjects objects, IOptionsMonitor<ImportExportPolicy> policy, ILogger<ImportExportAccess> logger)
{
    public enum Need
    {
        /// <summary>Exporting, or reading what's offered.</summary>
        Export,

        /// <summary>Previewing or applying an import: a recent sign-in, as for bulk actions.</summary>
        Import,

        /// <summary>Stopping an import, which only ever changes less.</summary>
        StopImport,
    }

    public AdminGate Gate => gate;

    public async Task<(AdminSession? Admin, ImportExportPolicy? Policy, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, Need need, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, null, refusal);
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return (admin, null, unavailable);
        }

        var current = policy.CurrentValue;
        if (!current.Enabled)
        {
            return (admin, null, Refuse(request, admin, AdminImportExportErrorCodes.Disabled, "Import and export are turned off in the broker policy.", "import and export are turned off"));
        }

        if (need == Need.Import && !gate.HasRecentSignIn(admin))
        {
            return (admin, null, Refuse(request, admin, AdminErrorCodes.ReauthenticationRequired, "Imports need a recent sign-in. Sign in again to continue.",
                admin.Ticket.SignedInAt is { } signedIn
                    ? $"signed in {signedIn:u}, longer ago than the policy allows"
                    : "the session's sign-in time is unknown (Entra didn't send auth_time), so it doesn't count as recent"));
        }

        return (admin, current, null);
    }

    /// <summary>Refuses an import or export request as a whole, logged as event 7681.</summary>
    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, request.Operation, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    [LoggerMessage(EventId = 7681, Level = LogLevel.Warning, Message = "Import or export refused for {Admin} ({Operation}): {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string operation, string reason);
}
