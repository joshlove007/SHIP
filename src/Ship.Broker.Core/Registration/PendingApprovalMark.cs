using System.Text;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Registration;

/// <summary>
/// Removes the "Pending approval" description from an account that was just turned on: left behind, it would show the account
/// as waiting again if someone turned it off before it was ever used. The account is on either way, so a failure is only logged.
/// </summary>
public sealed partial class PendingApprovalMark(
    IAdminObjectDirectory objects, IRegistrationDirectory registrations, ILogger<PendingApprovalMark> logger)
{
    public async Task ClearAsync(
        AdminSession admin, Guid account, string distinguishedName, string samAccountName, string? description, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (!string.Equals(description, RegistrationPolicy.PendingApprovalDescription, StringComparison.Ordinal))
        {
            return;
        }

        try
        {
            if (objects.IsAvailable)
            {
                var mark = Encoding.UTF8.GetBytes(RegistrationPolicy.PendingApprovalDescription);
                var cleared = await objects.ModifyAsync(
                    admin.Account, account, [new AdminModification("description", [mark], [])], permissive: true, cancellationToken);
                if (cleared != AdminChangeOutcome.Done)
                {
                    LogMarkLeft(logger, samAccountName, cleared.ToString());
                }
            }
            else
            {
                await registrations.ReplacePendingMarkAsync(distinguishedName, replacement: null, cancellationToken);
            }
        }
#pragma warning disable CA1031 // The account is on either way; the leftover description is only logged.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogMarkLeft(logger, samAccountName, ex.GetType().Name);
        }
    }

    [LoggerMessage(EventId = 4010, Level = LogLevel.Warning, Message = "{Account} was turned on, but its \"Pending approval\" description couldn't be removed: {Reason}.")]
    private static partial void LogMarkLeft(ILogger logger, string account, string reason);
}
