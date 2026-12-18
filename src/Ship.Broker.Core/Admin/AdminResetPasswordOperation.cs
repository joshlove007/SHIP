using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminOperations.ResetPassword"/>. Always needs a recent sign-in. SHIP's password rules apply through
/// <see cref="AdminPasswordScreen"/>, as for every password an admin chooses for someone else. They're checked after the
/// admin and the target are, so they say nothing to anyone else.
/// </summary>
public sealed class AdminResetPasswordOperation(
    AdminActions actions, IAdminDirectory directory, IAdminAccountDirectory accounts, AdminAccountLocks locks, AdminPasswordScreen screen, AdminResetNotice notice)
    : IBrokerOperation
{
    public string Name => AdminOperations.ResetPassword;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminPasswordResetRequest>(request, out var input) || !BrokerRequests.IsValidPassword(input.NewPassword) ||
            !AdminPasswordScreen.IsValidAccept(input.AcceptProblems))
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
                var summary = user.Summary;
                var owner = new PasswordOwner(summary.SamAccountName, summary.SamAccountName, summary.DisplayName, user.GivenName, user.Surname);
                return await screen.CheckAsync(admin.Account.SamAccountName, owner, input.NewPassword, "admin reset by " + admin.Account.SamAccountName, input.AcceptProblems, ct)
                    is { } refusal ? new AdminActions.Refusal(refusal.Respond, refusal.Reason) : null;
            },
            async (admin, user, ct) =>
            {
                AdminChangeOutcome outcome;
                using (await locks.EnterAsync(user.Summary.Id, ct))
                {
                    // Checked with the account locked, right before the reset, so "User cannot change password" can't be turned on
                    // in between: a user who may not change their password couldn't sign in having to.
                    outcome = input.MustChangeAtNextSignIn &&
                              await PasswordChangeAllowed.MayChangeAsync(accounts, admin.Account, user.Summary.Id, ct) != true
                        ? AdminChangeOutcome.MayNotChangePassword
                        : await directory.ResetPasswordAsync(admin.Account, user.Summary.Id, input.NewPassword, input.MustChangeAtNextSignIn, input.Unlock, ct);
                }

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
