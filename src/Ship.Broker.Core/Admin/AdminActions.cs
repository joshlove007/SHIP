using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The shared path of every change: admin check, target lookup (as the admin), the protected-account and recent sign-in
/// rules, the change itself, and one audit event for the outcome.
/// </summary>
public sealed partial class AdminActions(AdminGate gate, IAdminDirectory directory, ILogger<AdminActions> logger)
{
    public delegate (string Code, string Message, string Reason)? Check(AdminSession admin, AdminUserDetails user);

    public delegate Task<AdminChangeOutcome> Change(AdminSession admin, Guid user, CancellationToken cancellationToken);

    public async Task<BrokerResponse> RunAsync(
        BrokerRequest request, SessionRequest? session, string? targetText, string action, bool alwaysNeedsRecentSignIn, Check? check, Change change,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(change);
        if (AdminTarget.Parse(targetText) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var name = admin.Account.SamAccountName;
        if (await ReadAsync(directory, admin, target, cancellationToken) is not { } user)
        {
            LogRefused(logger, name, action, target.ToString(), "no such user, or not visible to the admin");
            return NotFound(request);
        }

        var label = $"{user.Summary.SamAccountName} ({user.Summary.Id:D})";
        BrokerResponse Refuse(string code, string message, string reason)
        {
            LogRefused(logger, name, action, label, reason);
            return BrokerResponse.Fail(request.Id, code, message);
        }

        if (user.IsCritical)
        {
            return Refuse(AdminErrorCodes.ProtectedAccount, "SHIP never changes the krbtgt account.", "krbtgt is never changed");
        }

        if (user.Summary.IsProtected && !gate.Policy.AllowProtectedAccounts)
        {
            return Refuse(AdminErrorCodes.ProtectedAccount,
                "Changes to protected accounts (members of groups like Domain Admins) are turned off on this broker.",
                "protected account (adminCount=1) and the policy doesn't allow it");
        }

        if ((alwaysNeedsRecentSignIn || user.Summary.IsProtected) && !gate.HasRecentSignIn(admin))
        {
            return Refuse(AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.",
                $"signed in {admin.Ticket.IssuedAt:u}, longer ago than the policy allows for this action");
        }

        if (check?.Invoke(admin, user) is { } failed)
        {
            return Refuse(failed.Code, failed.Message, failed.Reason);
        }

        AdminChangeOutcome outcome;
        try
        {
            outcome = await change(admin, user.Summary.Id, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogRefused(logger, name, action, label, "the directory call failed: " + ex.GetType().Name);
            throw;
        }

        switch (outcome)
        {
            case AdminChangeOutcome.Done:
                LogDone(logger, name, action, label);
                return BrokerResponse.Ok(request.Id, await ReadAsync(directory, admin, target, cancellationToken) ?? user);
            case AdminChangeOutcome.NotFound:
                LogRefused(logger, name, action, label, "the user disappeared before the change");
                return NotFound(request);
            case AdminChangeOutcome.AccessDenied:
                return Refuse(AdminErrorCodes.AccessDenied, "Active Directory says you don't have permission to do that.", "Active Directory denied access");
            case AdminChangeOutcome.PasswordRejected:
                return Refuse(AdminErrorCodes.PasswordRejected,
                    "The new password doesn't meet the domain's rules. Make it longer or more complex.", "the new password breaks a domain rule");
            case AdminChangeOutcome.MustChangeNotPossible:
                return Refuse(AdminErrorCodes.MustChangeNotPossible,
                    "This account's password is set never to expire, so it can't be made to change it at next sign-in. Untick that option, or turn off \"Password never expires\" in Active Directory first.",
                    "the password never expires, so must change at next sign-in can't apply");
            case AdminChangeOutcome.PartiallyApplied:
                LogPartial(logger, name, action, label);
                return BrokerResponse.Fail(request.Id, AdminErrorCodes.PartiallyApplied,
                    "The password was reset, but the other changes (must change at next sign-in, unlock) weren't applied. Check the account.");
            default:
                return Refuse(BrokerErrorCodes.BrokerError, "The directory couldn't make the change. The broker's event log has the details.", "the directory reported an error");
        }
    }

    /// <summary>Reads the target as the admin, marking accounts SHIP never changes.</summary>
    internal static async Task<AdminUserDetails?> ReadAsync(IAdminDirectory directory, AdminSession admin, AdminTarget target, CancellationToken cancellationToken)
    {
        var user = await directory.GetUserAsync(admin.Account, target, cancellationToken);
        return user is null ? null : user with { IsCritical = AdminDirectoryText.IsCriticalAccount(user.Summary.Sid, user.Summary.SamAccountName) };
    }

    internal static BrokerResponse NotFound(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, AdminErrorCodes.NotFound, "That user doesn't exist, or you can't see it.");

    [LoggerMessage(EventId = 7001, Level = LogLevel.Information, Message = "Admin {Admin}: {Action} for {Target} succeeded.")]
    private static partial void LogDone(ILogger logger, string admin, string action, string target);

    [LoggerMessage(EventId = 7002, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} for {Target} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string target, string reason);

    [LoggerMessage(EventId = 7004, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} for {Target} only partly applied: the password was reset, the rest wasn't.")]
    private static partial void LogPartial(ILogger logger, string admin, string action, string target);
}
