using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// <see cref="FamilyOperations.ResetPassword"/>: sets a kid's password, as the parent (or admin) through the admin console's
/// reset (S4U), so Active Directory's delegation decides (the Family preset grants Reset Password on the kids' OUs). It needs
/// a recent sign-in, follows SHIP's password rules strictly (no accepting a warning), and the kid keeps the password (no
/// "must change": kids are given one they can remember). The kids' fine-grained password policy, when there is one, is
/// what lets a simple passphrase through the domain's own rules.
/// </summary>
public sealed class FamilyResetPasswordOperation(FamilyActions actions, IAdminDirectory directory, PasswordQualityChecker quality) : IDirectoryWriteOperation
{
    public string Name => FamilyOperations.ResetPassword;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<FamilyPasswordRequest>(request, out var input) || !BrokerRequests.IsValidPassword(input.NewPassword))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        return actions.RunAsync(request, input.Session, input.Kid, input.AsAdmin, "set password", needsRecentSignIn: true, async (change, ct) =>
        {
            var kid = change.Kid;
            var owner = new PasswordOwner(kid.SamAccountName, kid.SamAccountName, kid.DisplayName, kid.Entry.Text("givenName"), kid.Entry.Text("sn"));
            var verdict = await quality.CheckAsync(input.NewPassword, owner, "family password by " + change.Actor.Account.SamAccountName, ct);
            if (!verdict.IsAllowed)
            {
                return (verdict.ToResponse(change.Request), "the new password breaks the password rules: " + verdict.Codes);
            }

            var outcome = await directory.ResetPasswordAsync(change.Actor.Account, kid.Id, input.NewPassword, mustChangeAtNextSignIn: false, unlock: false, ct);
            if (outcome != AdminChangeOutcome.Done)
            {
                var (refusal, reason) = FamilyActions.Failed(change.Request, outcome, change.Actor.IsAdmin);
                return (refusal, reason);
            }

            return (null, string.Empty);
        }, cancellationToken);
    }
}
