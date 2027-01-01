using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Dock;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary><see cref="SettingsOperations.RunAction"/>: one of a section's actions (such as a test email), for admins who signed in recently.</summary>
public sealed class SettingsActionOperation(AdminGate gate, SettingsService settings) : IBrokerOperation
{
    public string Name => SettingsOperations.RunAction;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SettingsActionRequest>(request, out var input) ||
            string.IsNullOrWhiteSpace(input.Section) || string.IsNullOrWhiteSpace(input.Action) ||
            input.Input is { Length: > SettingsActionRequest.MaxInputLength } || input.Input?.Any(char.IsControl) == true)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        // A Dock action changes what portals may do (a new security phrase, the full app): a new step-up each time (§12.2).
        if (DockPolicy.IsHostTrust(input.Section) && !gate.TakeNewStepUp(admin))
        {
            settings.RecordRefusal(admin, input.Section, $"{input.Action}: no new step-up for a change to the portals SHIP trusts");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, DockPolicy.NewStepUpMessage);
        }

        // Actions use the stored settings and secrets (a test email signs in with the SMTP password), so they need the same
        // recent sign-in as changes.
        if (!gate.HasRecentSignIn(admin, ConfirmGroups.ForSection(input.Section)))
        {
            settings.RecordRefusal(admin, input.Section, $"{input.Action}: signed in {admin.Ticket.IssuedAt:u}, longer ago than the policy allows");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.");
        }

        return await settings.RunActionAsync(request, admin, input, cancellationToken);
    }
}
