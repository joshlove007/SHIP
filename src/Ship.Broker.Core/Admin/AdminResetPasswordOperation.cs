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
    AdminActions actions, IAdminDirectory directory, IAdminAccountDirectory accounts, AdminPasswordScreen screen, AdminResetNotice notice) : IBrokerOperation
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
                if (input.MustChangeAtNextSignIn && await CannotChangeAsync(admin, user, ct) is { } cannot)
                {
                    return cannot;
                }

                var summary = user.Summary;
                var owner = new PasswordOwner(summary.SamAccountName, summary.SamAccountName, summary.DisplayName, user.GivenName, user.Surname);
                return await screen.CheckAsync(admin.Account.SamAccountName, owner, input.NewPassword, "admin reset by " + admin.Account.SamAccountName, input.AcceptProblems, ct)
                    is { } refusal ? new AdminActions.Refusal(refusal.Respond, refusal.Reason) : null;
            },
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

    /// <summary>
    /// Why the user can't be made to change their password at next sign-in when their permissions deny changing it (they
    /// couldn't sign in at all), or can't be read (fail closed); null when they may change it. Direct LDAP mode doesn't read
    /// permissions as the admin, so it isn't checked there.
    /// </summary>
    private async Task<AdminActions.Refusal?> CannotChangeAsync(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken)
    {
        bool? denied;
        try
        {
            denied = await accounts.ReadCannotChangePasswordAsync(admin.Account, user.Summary.Id, cancellationToken);
        }
        catch (NotSupportedException)
        {
            return null;
        }

        return denied switch
        {
            false => null,
            true => new AdminActions.Refusal(request => BrokerResponse.Fail(request.Id, AdminErrorCodes.MustChangeNotPossible,
                    "This user isn't allowed to change their password (\"User cannot change password\" is on), so they can't be made to change it at next sign-in. Untick that option, or turn off \"User cannot change password\" on the Account tab first."),
                "the user can't change their password, so must change at next sign-in can't apply"),
            null => new AdminActions.Refusal(request => BrokerResponse.Fail(request.Id, AdminErrorCodes.MustChangeNotPossible,
                    "SHIP couldn't read this user's permissions, so it can't tell whether they may change their password. Untick \"must change at next sign-in\", or check the account's permissions."),
                "the account's permissions can't be read, so must change at next sign-in might not be possible"),
        };
    }
}
