using Microsoft.Extensions.Options;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Settings;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminOperations.Capabilities"/>: whether this session may use the console. Non-admins get a "no", not an error.</summary>
public sealed class AdminCapabilitiesOperation(AdminGate gate, AdminObjects objects, EntraSignInTimeStatus signInTime, FamilyGate family, FamilyKids kids,
    IOptionsMonitor<Registration.RegistrationPolicy> registration, DirectoryFeed.IDirectoryFeedSource? feedSource = null) : IBrokerOperation
{
    public string Name => AdminOperations.Capabilities;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (access, session) = await gate.CheckAsync(input, request.Operation, cancellationToken);
        if (access == AdminAccess.InvalidSession)
        {
            return SessionResolver.InvalidSession(request);
        }

        var isAdmin = access == AdminAccess.Admin;
        // An unusable Family section reads as off here, like on Home; it never breaks the console.
        var familyPolicy = family.PolicyOrNull;
        return BrokerResponse.Ok(request.Id, new AdminCapabilities(
            isAdmin,
            access != AdminAccess.ConsoleDisabled,
            isAdmin ? gate.RecentSignInUntil(session!.Ticket) : null,
            gate.Policy.AllowProtectedAccounts,
            objects.IsAvailable,
            access == AdminAccess.OutsideNetwork,
            ObjectsLimited: objects.IsLimited,
            MicrosoftSignInTimeMissing: isAdmin && signInTime.Missing,
            FreshSignInNotAsked: !gate.Policy.ConfirmItsYou,
            StrictRecentSignInUntil: isAdmin ? gate.StrictRecentSignInUntil(session!.Ticket) : null,
            FamilyAccountsOn: isAdmin && familyPolicy?.Enabled == true && kids.Directory.FamilyAvailable,
            // With family accounts off there's no parent, so the manager is just the manager.
            FamilyParentIsManager: familyPolicy is not { Enabled: true, ParentAttribute: FamilyParentLink.Secretary } || !kids.Directory.FamilyAvailable,
            RegistrationApprovalOn: isAdmin && registration.CurrentOrNull() is { Enabled: true, RequireApproval: true })
        {
            ByGroup = true,
            PersonKindsOffered = isAdmin && feedSource is not null and not DirectoryFeed.NoDirectoryFeedSource,
            TrustRecentSignInUntil = isAdmin ? gate.RecentSignInUntil(session!.Ticket, ConfirmGroup.TrustSettings) : null,
            PasswordResetSignInUntil = isAdmin ? gate.RecentSignInUntil(session!.Ticket, ConfirmGroup.PasswordResets) : null,
            ProofUntil = isAdmin ? session!.Ticket.SignedInAt + gate.Policy.ProtectedActionMaxSignInAge : null,
            ProofOffered = true,
            NewStepUpUntil = isAdmin ? gate.NewStepUpUntil(session!.Ticket) : null,
            NewStepUpOffered = true,
        });
    }
}
