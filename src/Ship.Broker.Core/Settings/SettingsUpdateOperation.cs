using System.Text.Json;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Dock;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary><see cref="SettingsOperations.Update"/>: saves one section, for admins who signed in recently.</summary>
public sealed class SettingsUpdateOperation(AdminGate gate, SettingsService settings) : IDirectoryWriteOperation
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

        // Which portals may show SHIP, and what they may do there: a new step-up for each change (Dock 1.6 §12.2). Taken first,
        // so the checks below still count the proof it used.
        if (DockPolicy.IsHostTrust(input.Section) && !gate.TakeNewStepUp(admin))
        {
            settings.RecordRefusal(admin, input.Section, "no new step-up for a change to the portals SHIP trusts");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, DockPolicy.NewStepUpMessage);
        }

        // Sections in the sensitive groups are checked by the save itself, which lets a change that only asks more often through.
        var group = ConfirmGroups.ForSection(input.Section);
        if (group == ConfirmGroup.Accounts && !gate.HasRecentSignIn(admin))
        {
            settings.RecordRefusal(admin, input.Section, $"signed in {admin.Ticket.IssuedAt:u}, longer ago than the policy allows for changes");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Changing settings needs a recent sign-in. Sign in again to continue.");
        }

        return await settings.UpdateAsync(request, admin, input, gate.HasRecentSignIn(admin, group), gate.HasProofNow(admin), cancellationToken);
    }
}
