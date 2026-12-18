using System.Text.Json;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary><see cref="SettingsOperations.Update"/>: saves one section, for admins who signed in recently.</summary>
public sealed class SettingsUpdateOperation(AdminGate gate, SettingsService settings, AdminAccountLocks locks) : IBrokerOperation
{
    public string Name => SettingsOperations.Update;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SettingsUpdateRequest>(request, out var input) ||
            string.IsNullOrWhiteSpace(input.Section) || input.Section.Length > 100 || input.Version is null ||
            input.Values.ValueKind != JsonValueKind.Object || input.Secrets?.Count > 20)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (!gate.HasRecentSignIn(admin))
        {
            settings.RecordRefusal(admin, input.Section, $"signed in {admin.Ticket.IssuedAt:u}, longer ago than the policy allows for changes");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Changing settings needs a recent sign-in. Sign in again to continue.");
        }

        // A new admin group is checked and published under the admin-group lock and the admin's routes lock, so a removal,
        // rename, move or delete running meanwhile (by any admin) is judged against the group configured when it runs.
        using var held = string.Equals(input.Section.Trim(), AdminPolicy.SectionName, StringComparison.OrdinalIgnoreCase)
            ? await locks.EnterAdminGroupAsync(admin, cancellationToken)
            : null;
        return await settings.UpdateAsync(request, admin, input, cancellationToken);
    }
}
