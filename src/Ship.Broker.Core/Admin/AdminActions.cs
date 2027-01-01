using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The shared path of every change: admin check, target lookup (as the admin), the protected-account and recent sign-in
/// rules, the change itself, and one audit event for the outcome.
/// </summary>
public sealed partial class AdminActions(
    AdminGate gate, IAdminDirectory directory, SecurityQuestions questions, Authenticators authenticators, Passkeys.Passkeys passkeys, ILogger<AdminActions> logger,
    DirectoryFeed.PersonKinds? kinds = null)
{
    public delegate (string Code, string Message, string Reason)? Check(AdminSession admin, AdminUserDetails user);

    /// <summary>A check that needs to wait on something, after <see cref="Check"/>; its refusal may carry a payload.</summary>
    public delegate Task<Refusal?> Screen(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken);

    public delegate Task<AdminChangeOutcome> Change(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken);

    /// <summary>How many times a change that met a conflict (<see cref="AdminChangeOutcome.Conflict"/>) is read and tried again.</summary>
    private const int MaxAttempts = 3;

    public Task<BrokerResponse> RunAsync(
        BrokerRequest request, SessionRequest? session, string? targetText, string action, bool alwaysNeedsRecentSignIn, Check? check, Change change,
        CancellationToken cancellationToken) =>
        RunAsync(request, session, targetText, action, alwaysNeedsRecentSignIn, check, screen: null, change, cancellationToken);

    public async Task<BrokerResponse> RunAsync(
        BrokerRequest request, SessionRequest? session, string? targetText, string action, bool alwaysNeedsRecentSignIn, Check? check, Screen? screen,
        Change change, CancellationToken cancellationToken)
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
        if (await ReadUserAsync(admin, target, cancellationToken) is not { } user)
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

        // A SHIP admin's account (adminCount or not) is a way into the console, so changing it waits for a fresh sign-in too.
        // Signing someone out everywhere doesn't take an account over, so membership doesn't count there.
        var adminAccount = request.Operation != AdminOperations.SignOutSessions &&
            await gate.StaleForAdminAccountAsync(admin, AdminObjectKind.User, user.Summary.Sid, cancellationToken);

        // The shared rules, on the user as read now: before the change, and again before each retry after a conflict, so
        // an account that became critical or protected meanwhile is never changed.
        BrokerResponse? Checked(AdminUserDetails current)
        {
            if (current.IsCritical)
            {
                return Refuse(AdminErrorCodes.ProtectedAccount, "SHIP never changes the krbtgt account.", "krbtgt is never changed");
            }

            if (current.Summary.IsProtected && !gate.Policy.AllowProtectedAccounts)
            {
                return Refuse(AdminErrorCodes.ProtectedAccount,
                    "Changes to protected accounts (members of groups like Domain Admins) are turned off on this broker.",
                    "protected account (adminCount=1) and the policy doesn't allow it");
            }

            var self = AdminSelfChanges.IsSelf(admin, current.Summary.Id, current.Summary.Sid);

            // Signing yourself out everywhere is how a compromised account is secured, so it never waits for a sign-in.
            var never = self && request.Operation == AdminOperations.SignOutSessions;
            var always = current.Summary.IsProtected || self || adminAccount;
            if (!never && (always ? !gate.HasStrictRecentSignIn(admin) : alwaysNeedsRecentSignIn && !gate.HasRecentSignIn(admin,
                    request.Operation == AdminOperations.ResetPassword ? ConfirmGroup.PasswordResets : ConfirmGroup.Accounts)))
            {
                return Refuse(AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.",
                    admin.Ticket.SignedInAt is { } signedIn
                        ? $"signed in {signedIn:u}, longer ago than the policy allows for this action"
                        : "the session's sign-in time is unknown (Entra didn't send auth_time), so it doesn't count as recent");
            }

            return check?.Invoke(admin, current) is { } failed ? Refuse(failed.Code, failed.Message, failed.Reason) : null;
        }

        // The shared rules first, so a screen (the password rules) says nothing about an account SHIP won't change anyway.
        if (Checked(user) is { } early)
        {
            return early;
        }

        if (screen is not null && await screen(admin, user, cancellationToken) is { } screened)
        {
            LogRefused(logger, name, action, label, screened.Reason);
            return screened.Response(request);
        }

        AdminChangeOutcome outcome;
        for (var attempt = 1; ; attempt++)
        {
            if (Checked(user) is { } refused)
            {
                return refused;
            }

            try
            {
                outcome = await change(admin, user, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogRefused(logger, name, action, label, "the directory call failed: " + ex.GetType().Name);
                throw;
            }

            // Changed by someone else between the read and the write: read it again and start over, checks included.
            if (outcome != AdminChangeOutcome.Conflict || attempt >= MaxAttempts || await ReadUserAsync(admin, target, cancellationToken) is not { } reread)
            {
                break;
            }

            user = reread;
        }

        switch (outcome)
        {
            case AdminChangeOutcome.Done:
                LogDone(logger, name, action, label);
                return BrokerResponse.Ok(request.Id, await ReadUserAsync(admin, target, cancellationToken) ?? user);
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
            case AdminChangeOutcome.SelfLockout:
                return Refuse(AdminErrorCodes.SelfAction,
                    "You'd have to change your password at next sign-in but you aren't allowed to change it (or SHIP couldn't read whether you are), so you couldn't sign in. Untick \"must change\", or turn off \"User cannot change password\" first.",
                    "admin tried to make their own account change its password while it can't change it, or that couldn't be read");
            case AdminChangeOutcome.MayNotChangePassword:
                return Refuse(AdminErrorCodes.MustChangeNotPossible,
                    "This user may not be allowed to change their password (\"User cannot change password\" is on, or SHIP couldn't read their permissions), so they can't be made to change it at next sign-in. Untick that option, or turn off \"User cannot change password\" on the Account tab first.",
                    "the user may not be allowed to change their password, so must change at next sign-in can't apply");
            case AdminChangeOutcome.Conflict:
                return Refuse(AdminErrorCodes.ChangedMeanwhile, "It changed since you opened it. Reload and try again.", "the user changed meanwhile");
            case AdminChangeOutcome.PartiallyApplied:
                LogPartial(logger, name, action, label);
                return BrokerResponse.Fail(request.Id, AdminErrorCodes.PartiallyApplied,
                    "The password was reset, but the other changes (must change at next sign-in, unlock) weren't applied. Check the account.");
            default:
                return Refuse(BrokerErrorCodes.BrokerError, "The directory couldn't make the change. The broker's event log has the details.", "the directory reported an error");
        }
    }

    /// <summary>
    /// Reads the target as the admin, marking accounts SHIP never changes and, when security questions or authenticator apps
    /// are on, whether the user has answers or an authenticator stored. Those flags are read with the broker's rights, since
    /// the attributes are usually confidential; the answers and secrets themselves never leave the broker.
    /// </summary>
    public async Task<AdminUserDetails?> ReadUserAsync(AdminSession admin, AdminTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(target);
        var user = await directory.GetUserAsync(admin.Account, target, cancellationToken);
        if (user is null)
        {
            return null;
        }

        AuditScope.AddTarget(user.Summary.Id, user.Summary.Sid);
        user = user with
        {
            IsCritical = AdminDirectoryText.IsCriticalAccount(user.Summary.Sid, user.Summary.SamAccountName),
            PersonOverride = kinds?.Choice(user.Summary.Id),
        };
        // Extras on the details page: an Authenticator or SecurityQuestions section that can't be used mustn't stop it loading.
        if (authenticators.PolicyOrNull is { Enabled: true })
        {
            try
            {
                user = user with { AuthenticatorSet = (await authenticators.ReadWithoutSecretAsync(ToAccount(user), cancellationToken)).IsSet };
            }
#pragma warning disable CA1031 // The flag is a nicety; the details page must still load if the store can't be read.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                LogAuthenticatorUnreadable(logger, ex, user.Summary.SamAccountName);
            }
        }

        user = user with { PasskeyCount = await passkeys.CountAsync(user.Summary.Id, user.Summary.SamAccountName, cancellationToken) };
        if (questions.PolicyOrNull is not { Enabled: true })
        {
            return user;
        }

        try
        {
            var (set, _) = await questions.ReadAsync(ToAccount(user), cancellationToken);
            return user with { SecurityQuestionsSet = set is not null && questions.Usable(set).Count > 0 };
        }
#pragma warning disable CA1031 // The flag is a nicety; the details page must still load if the store can't be read.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogQuestionsUnreadable(logger, ex, user.Summary.SamAccountName);
            return user;
        }
    }

    /// <summary>The target as the directory account the rest of the broker works with.</summary>
    public static DirectoryAccount ToAccount(AdminUserDetails user)
    {
        ArgumentNullException.ThrowIfNull(user);
        var summary = user.Summary;
        return new DirectoryAccount(summary.Sid, summary.SamAccountName, summary.UserPrincipalName, summary.DisplayName, user.DistinguishedName, summary.Enabled, summary.Id);
    }

    internal static BrokerResponse NotFound(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, AdminErrorCodes.NotFound, "That user doesn't exist, or you can't see it.");

    /// <summary>Why a <see cref="Screen"/> refused: the answer for the portal and the reason for the event log.</summary>
    public sealed record Refusal(Func<BrokerRequest, BrokerResponse> Response, string Reason);

    [LoggerMessage(EventId = 7001, Level = LogLevel.Information, Message = "Admin {Admin}: {Action} for {Target} succeeded.")]
    private static partial void LogDone(ILogger logger, string admin, string action, string target);

    [LoggerMessage(EventId = 7002, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} for {Target} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string target, string reason);

    [LoggerMessage(EventId = 6112, Level = LogLevel.Error, Message = "Couldn't read whether {Account} has security answers stored.")]
    private static partial void LogQuestionsUnreadable(ILogger logger, Exception exception, string account);

    [LoggerMessage(EventId = 1220, Level = LogLevel.Error, Message = "Couldn't read whether {Account} has an authenticator app set up.")]
    private static partial void LogAuthenticatorUnreadable(ILogger logger, Exception exception, string account);

    [LoggerMessage(EventId = 7004, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} for {Target} only partly applied: the password was reset, the rest wasn't.")]
    private static partial void LogPartial(ILogger logger, string admin, string action, string target);
}
