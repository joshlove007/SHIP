using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminOperations.ResetPassword"/>. Always needs a recent sign-in.</summary>
public sealed class AdminResetPasswordOperation(AdminActions actions, IAdminDirectory directory, AdminResetNotice notice) : IBrokerOperation
{
    public string Name => AdminOperations.ResetPassword;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminPasswordResetRequest>(request, out var input) || !BrokerRequests.IsValidPassword(input.NewPassword))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        var action = "reset password" +
            (input.MustChangeAtNextSignIn ? ", must change at next sign-in" : string.Empty) +
            (input.Unlock ? ", unlock" : string.Empty) +
            (input.Notify ? ", notify the user" : string.Empty);
        return actions.RunAsync(request, input.Session, input.Target, action, alwaysNeedsRecentSignIn: true, check: null,
            async (admin, user, ct) =>
            {
                var outcome = await directory.ResetPasswordAsync(admin.Account, user.Summary.Id, input.NewPassword, input.MustChangeAtNextSignIn, input.Unlock, ct);
                // The password changed in both cases, so the user hears about it either way.
                if (input.Notify && outcome is AdminChangeOutcome.Done or AdminChangeOutcome.PartiallyApplied)
                {
                    await notice.SendAsync(admin, user, input.MustChangeAtNextSignIn && outcome == AdminChangeOutcome.Done);
                }

                return outcome;
            },
            cancellationToken);
    }
}
