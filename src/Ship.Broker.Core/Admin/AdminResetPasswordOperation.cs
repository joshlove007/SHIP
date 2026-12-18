using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminOperations.ResetPassword"/>. Always needs a recent sign-in. SHIP's password rules apply as
/// <see cref="PasswordRulesPolicy.AdminResets"/> says: enforced, only warned about (the admin may go ahead, and the event log
/// records it), or not at all. They're checked after the admin and the target are, so they say nothing to anyone else.
/// </summary>
public sealed partial class AdminResetPasswordOperation(
    AdminActions actions, IAdminDirectory directory, PasswordQualityChecker quality, AdminResetNotice notice, ILogger<AdminResetPasswordOperation> logger) : IBrokerOperation
{
    // There are fewer rules than this; anything longer isn't a list the portal showed.
    private const int MaxAcceptedProblems = 16;

    public string Name => AdminOperations.ResetPassword;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminPasswordResetRequest>(request, out var input) || !BrokerRequests.IsValidPassword(input.NewPassword) ||
            input.AcceptProblems is { Count: > MaxAcceptedProblems } || input.AcceptProblems?.Any(code => code is not { Length: > 0 and <= 64 }) == true)
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        var action = "reset password" +
            (input.MustChangeAtNextSignIn ? ", must change at next sign-in" : string.Empty) +
            (input.Unlock ? ", unlock" : string.Empty) +
            (input.Notify ? ", notify the user" : string.Empty);
        return actions.RunAsync(request, input.Session, input.Target, action, alwaysNeedsRecentSignIn: true, check: null,
            (admin, user, ct) => ScreenAsync(admin, user, input, ct),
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

    private async Task<AdminActions.Refusal?> ScreenAsync(AdminSession admin, AdminUserDetails user, AdminPasswordResetRequest input, CancellationToken cancellationToken)
    {
        // Without usable rules SHIP can't tell whether they'd warn or refuse, so it refuses.
        var rules = quality.Rules;
        if (rules?.AdminResets == AdminResetRules.Off)
        {
            return null;
        }

        var summary = user.Summary;
        var owner = new PasswordOwner(summary.SamAccountName, summary.SamAccountName, summary.DisplayName, user.GivenName, user.Surname);
        var verdict = await quality.CheckAsync(rules, input.NewPassword, owner, "admin reset by " + admin.Account.SamAccountName, cancellationToken);
        if (verdict.IsAllowed)
        {
            return null;
        }

        if (verdict.RulesUnavailable || rules!.AdminResets == AdminResetRules.Enforce)
        {
            return new AdminActions.Refusal(request => verdict.ToResponse(request), "the new password breaks the password rules: " + verdict.Codes);
        }

        // Only what the admin was shown counts as accepted: a problem found now that wasn't in the warning (say the breach
        // check worked this time) is warned about again.
        if (input.AcceptProblems is { Count: > 0 } accepted && verdict.Problems.All(problem => accepted.Contains(problem.Code, StringComparer.Ordinal)))
        {
            LogAccepted(logger, admin.Account.SamAccountName, summary.SamAccountName, verdict.Codes);
            return null;
        }

        return new AdminActions.Refusal(
            request => verdict.ToResponse(request, PasswordQualityErrorCodes.Warning),
            "the new password breaks the password rules, so the admin was asked to confirm it: " + verdict.Codes);
    }

    [LoggerMessage(EventId = 1303, Level = LogLevel.Warning, Message = "Admin {Admin} chose to reset the password of {Account} to one that breaks the password rules ({Problems}) after being warned.")]
    private static partial void LogAccepted(ILogger logger, string admin, string account, string problems);
}
