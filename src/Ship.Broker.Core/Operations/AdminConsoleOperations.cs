using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Channel;

namespace Ship.Broker.Core.Operations;

/// <summary>A session that passed the admin check.</summary>
public sealed record AdminSession(DirectoryAccount Account, SessionTicket Ticket);

public enum AdminAccess
{
    InvalidSession,
    ConsoleDisabled,
    NotAdmin,
    Admin,
}

/// <summary>
/// The front door of every admin operation: a valid session ticket, a configured admin group, and membership of it
/// (nested groups count). Nothing the portal says about the user's role is trusted.
/// </summary>
public sealed partial class AdminGate(
    SessionResolver sessions, IAdminDirectory directory, IOptions<AdminPolicy> options, TimeProvider timeProvider, ILogger<AdminGate> logger)
{
    public AdminPolicy Policy => options.Value;

    public async Task<(AdminAccess Access, ResolvedSession? Session)> CheckAsync(SessionRequest? session, CancellationToken cancellationToken)
    {
        if (await sessions.ResolveSessionAsync(session, cancellationToken) is not { } resolved)
        {
            return (AdminAccess.InvalidSession, null);
        }

        if (!Policy.ConsoleEnabled)
        {
            return (AdminAccess.ConsoleDisabled, resolved);
        }

        return await directory.IsMemberOfGroupAsync(resolved.Account, Policy.Group!.Trim(), cancellationToken)
            ? (AdminAccess.Admin, resolved)
            : (AdminAccess.NotAdmin, resolved);
    }

    /// <summary>The admin behind the session, or the response refusing the request.</summary>
    public async Task<(AdminSession? Admin, BrokerResponse? Refusal)> EnterAsync(BrokerRequest request, SessionRequest? session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (access, resolved) = await CheckAsync(session, cancellationToken);
        switch (access)
        {
            case AdminAccess.Admin:
                return (new AdminSession(resolved!.Account, resolved.Ticket), null);
            case AdminAccess.ConsoleDisabled:
                LogConsoleRefused(logger, resolved!.Account.SamAccountName, request.Operation, "the console is turned off (no admin group in the broker policy)");
                return (null, BrokerResponse.Fail(request.Id, AdminErrorCodes.ConsoleDisabled,
                    "The directory admin console is turned off. An administrator can turn it on in the broker's policy."));
            case AdminAccess.NotAdmin:
                LogConsoleRefused(logger, resolved!.Account.SamAccountName, request.Operation, "not a member of the admin group");
                return (null, BrokerResponse.Fail(request.Id, AdminErrorCodes.NotAdmin, "Your account isn't allowed to use the directory admin console."));
            default:
                return (null, SessionResolver.InvalidSession(request));
        }
    }

    public DateTimeOffset RecentSignInUntil(SessionTicket ticket)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        return ticket.IssuedAt + Policy.ProtectedActionMaxSignInAge;
    }

    public bool HasRecentSignIn(AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return timeProvider.GetUtcNow() <= RecentSignInUntil(admin.Ticket);
    }

    [LoggerMessage(EventId = 7003, Level = LogLevel.Warning, Message = "Directory admin console refused {Account} ({Operation}): {Reason}.")]
    private static partial void LogConsoleRefused(ILogger logger, string account, string operation, string reason);
}

/// <summary><see cref="AdminOperations.Capabilities"/>: whether this session may use the console. Non-admins get a "no", not an error.</summary>
public sealed class AdminCapabilitiesOperation(AdminGate gate) : IBrokerOperation
{
    public string Name => AdminOperations.Capabilities;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (access, session) = await gate.CheckAsync(input, cancellationToken);
        if (access == AdminAccess.InvalidSession)
        {
            return SessionResolver.InvalidSession(request);
        }

        var isAdmin = access == AdminAccess.Admin;
        return BrokerResponse.Ok(request.Id, new AdminCapabilities(
            isAdmin,
            access != AdminAccess.ConsoleDisabled,
            isAdmin ? gate.RecentSignInUntil(session!.Ticket) : null,
            gate.Policy.AllowProtectedAccounts));
    }
}

/// <summary><see cref="AdminOperations.SearchUsers"/>, run as the admin.</summary>
public sealed class AdminSearchUsersOperation(AdminGate gate, IAdminDirectory directory) : IBrokerOperation
{
    /// <summary>The directory looks at no more than this many matches; a broader search has to be narrowed down.</summary>
    public const int MaxScannedResults = 1000;

    public string Name => AdminOperations.SearchUsers;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminUserSearchRequest>(request, out var input) ||
            input.Query is { Length: > AdminUserSearchRequest.MaxQueryLength } ||
            input.Query?.Any(char.IsControl) == true ||
            input.Page < 0)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var pageSize = Math.Clamp(input.PageSize, 1, AdminUserSearchRequest.MaxPageSize);
        if ((long)(input.Page + 1) * pageSize > MaxScannedResults)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var text = input.Query?.Trim() ?? string.Empty;
        var result = await directory.SearchUsersAsync(
            admin.Account, new AdminUserSearch(text, AdminDirectoryText.UserSearchFilter(text), input.Page, pageSize), cancellationToken);
        return BrokerResponse.Ok(request.Id, result with
        {
            Users = [.. result.Users.Take(pageSize)],
            Page = input.Page,
            PageSize = pageSize,
            HasMore = (result.HasMore || result.Users.Count > pageSize) && (long)(input.Page + 2) * pageSize <= MaxScannedResults,
        });
    }
}

/// <summary><see cref="AdminOperations.GetUser"/>, read as the admin.</summary>
public sealed class AdminGetUserOperation(AdminGate gate, IAdminDirectory directory) : IBrokerOperation
{
    public string Name => AdminOperations.GetUser;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminUserRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        return await AdminActions.ReadAsync(directory, admin, target, cancellationToken) is { } user
            ? BrokerResponse.Ok(request.Id, user)
            : AdminActions.NotFound(request);
    }
}

/// <summary><see cref="AdminOperations.ResetPassword"/>. Always needs a recent sign-in.</summary>
public sealed class AdminResetPasswordOperation(AdminActions actions, IAdminDirectory directory) : IBrokerOperation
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
            (input.Unlock ? ", unlock" : string.Empty);
        return actions.RunAsync(request, input.Session, input.Target, action, alwaysNeedsRecentSignIn: true, check: null,
            (admin, user, ct) => directory.ResetPasswordAsync(admin.Account, user, input.NewPassword, input.MustChangeAtNextSignIn, input.Unlock, ct),
            cancellationToken);
    }
}

/// <summary><see cref="AdminOperations.Unlock"/>.</summary>
public sealed class AdminUnlockOperation(AdminActions actions, IAdminDirectory directory) : IBrokerOperation
{
    public string Name => AdminOperations.Unlock;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, "unlock", alwaysNeedsRecentSignIn: false, check: null,
                (admin, user, ct) => directory.UnlockAsync(admin.Account, user, ct), cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}

/// <summary><see cref="AdminOperations.SetEnabled"/>. Admins can't disable themselves here.</summary>
public sealed class AdminSetEnabledOperation(AdminActions actions, IAdminDirectory directory) : IBrokerOperation
{
    public string Name => AdminOperations.SetEnabled;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminSetEnabledRequest>(request, out var input))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        return actions.RunAsync(request, input.Session, input.Target, input.Enabled ? "enable" : "disable", alwaysNeedsRecentSignIn: false,
            (admin, user) => !input.Enabled && string.Equals(admin.Account.Sid, user.Summary.Sid, StringComparison.OrdinalIgnoreCase)
                ? (AdminErrorCodes.SelfAction, "You can't disable your own account here.", "admin tried to disable their own account")
                : null,
            (admin, user, ct) => directory.SetEnabledAsync(admin.Account, user, input.Enabled, ct),
            cancellationToken);
    }
}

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
