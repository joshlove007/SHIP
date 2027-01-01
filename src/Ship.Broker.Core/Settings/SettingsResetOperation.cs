using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Dock;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary><see cref="SettingsOperations.Reset"/>: puts one section back to its defaults, for admins who signed in recently.</summary>
public sealed class SettingsResetOperation(AdminGate gate, SettingsService settings) : IDirectoryWriteOperation
{
    public string Name => SettingsOperations.Reset;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SettingsResetRequest>(request, out var input) ||
            string.IsNullOrWhiteSpace(input.Section) || input.Section.Length > 100 || input.Version is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (DockPolicy.IsHostTrust(input.Section) && !gate.TakeNewStepUp(admin))
        {
            settings.RecordRefusal(admin, input.Section, "no new step-up for a change to the portals SHIP trusts");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, DockPolicy.NewStepUpMessage);
        }

        var group = ConfirmGroups.ForSection(input.Section);
        if (!gate.HasRecentSignIn(admin, group))
        {
            settings.RecordRefusal(admin, input.Section, $"signed in {admin.Ticket.IssuedAt:u}, longer ago than the policy allows for changes");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Changing settings needs a recent sign-in. Sign in again to continue.");
        }

        return await settings.ResetAsync(request, admin, input, gate.HasRecentSignIn(admin, group), gate.HasProofNow(admin), cancellationToken);
    }
}