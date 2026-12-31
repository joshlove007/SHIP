using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// An admin's invite: a set-password link (<see cref="HelpdeskLinks"/>) shown to the admin, who hands it over. It works once,
/// for <see cref="Lifetime"/>, and the password is set as that admin when it's used, after checking again that they're still
/// an admin and the account may still be changed. Never for protected accounts, whoever holds the link could take over.
/// </summary>
public sealed partial class AdminInvites(
    AdminGate gate, AdminActions actions, IAdminDirectory directory, IAccountDirectory accounts, HelpdeskLinks links, PortalAddress portal,
    HelpdeskTargets targets, IOptionsMonitor<HelpdeskPolicy> helpdesk, ILogger<AdminInvites> logger)
{
    private const string PrivilegedMessage =
        "This account can't be invited by link: it's an admin, help desk, app, protected or system account, or SHIP couldn't tell. Reset its password instead.";

    private const string NoTimestampMessage =
        "This directory doesn't say when this password last changed, so an invite couldn't end when it does. Reset the password instead.";

    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    public async Task<BrokerResponse> CreateAsync(BrokerRequest request, AdminUserRequest input, CancellationToken cancellationToken)
    {
        if (AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (await actions.ReadUserAsync(admin, target, cancellationToken) is not { } user)
        {
            return AdminActions.NotFound(request);
        }

        var (code, message) =
            Blocker(user) is { } blocker ? (AdminErrorCodes.ProtectedAccount, blocker)
            : AdminSelfChanges.IsSelf(admin, user.Summary.Id, user.Summary.Sid) ? (AdminErrorCodes.SelfAction, "You can't invite yourself.")
            : !gate.HasStrictRecentSignIn(admin) ? (AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.")
            : (user.PasswordLastSet, user.PasswordMustChange) == (null, false) ? (BrokerErrorCodes.InvalidRequest, NoTimestampMessage)
            : await PrivilegedAsync(admin.Account, user, cancellationToken) is not null ? (AdminErrorCodes.ProtectedAccount, PrivilegedMessage)
            : (null, string.Empty);
        if (code is not null)
        {
            LogRefused(logger, admin.Account.SamAccountName, user.Summary.SamAccountName, message);
            return BrokerResponse.Fail(request.Id, code, message);
        }

        if (links.Issue(admin.Account.Sid, admin.Account.SamAccountName, user.Summary.Id, user.Summary.Sid, user.Summary.SamAccountName,
                user.Summary.DisplayName, Lifetime, (user.PasswordLastSet, user.PasswordMustChange), mayUnlock: true, fromAdmin: true, enrol: true)
            is not { } issued)
        {
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "SHIP has too many links waiting. Try again later.");
        }

        LogIssued(logger, admin.Account.SamAccountName, user.Summary.SamAccountName, issued.Link.ExpiresAt);
        var address = portal.Current?.AbsoluteUri.TrimEnd('/') ?? string.Empty;
        return BrokerResponse.Ok(request.Id, new AdminInviteResult(address + HelpdeskResetPasswordOperation.LinkPath + issued.Token, issued.Link.ExpiresAt));
    }

    /// <summary>Everything an invite depends on, checked again when it's used; a reason (for the event log) when it can't be.</summary>
    internal async Task<(HelpdeskPolicy? Policy, DirectoryAccount? Sender, HelpdeskTarget? Target, string? Reason)> CheckAsync(
        HelpdeskLink link, CancellationToken cancellationToken)
    {
        var current = gate.Policy;
        if (!current.ConsoleEnabled)
        {
            return (null, null, null, "the admin console is turned off");
        }

        if (await accounts.FindBySidAsync(link.HelpdeskSid, cancellationToken) is not { } admin || !AccountPolicy.CanSignIn(admin) ||
            !await directory.IsMemberOfGroupAsync(admin, current.Group!.Trim(), cancellationToken))
        {
            return (null, null, null, $"the admin who made it ({link.HelpdeskName}) is no longer an admin");
        }

        if (await directory.GetUserAsync(admin, AdminTarget.FromGuid(link.TargetId), cancellationToken) is not { } user ||
            !string.Equals(user.Summary.Sid, link.TargetSid, StringComparison.OrdinalIgnoreCase) ||
            await accounts.FindBySidAsync(link.TargetSid, cancellationToken) is null)
        {
            return (null, null, null, "the account is gone or was replaced");
        }

        if (Blocker(user) is { } blocker)
        {
            return (null, null, null, blocker);
        }

        if (await PrivilegedAsync(admin, user, cancellationToken) is { } privileged)
        {
            return (null, null, null, "the account can't be invited by link: " + privileged);
        }

        return link.PasswordState is (null, false) || (user.PasswordLastSet, user.PasswordMustChange) != link.PasswordState
            ? (null, null, null, "the account's password changed since the link was made")
            : (null, admin, new HelpdeskTarget(user, null, null, null), null);
    }

    /// <summary>Ends the account's waiting link, whoever made it.</summary>
    public async Task<BrokerResponse> CancelAsync(BrokerRequest request, AdminUserRequest input, CancellationToken cancellationToken)
    {
        if (AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (await actions.ReadUserAsync(admin, target, cancellationToken) is not { } user)
        {
            return AdminActions.NotFound(request);
        }

        var ended = links.EndFor(user.Summary.Sid);
        if (ended)
        {
            LogCancelled(logger, admin.Account.SamAccountName, user.Summary.SamAccountName);
        }

        return BrokerResponse.Ok(request.Id, new AdminInviteCancelResult(ended));
    }

    // The same accounts the helpdesk never changes. A Helpdesk section that can't be used refuses too.
    private async Task<string?> PrivilegedAsync(DirectoryAccount admin, AdminUserDetails user, CancellationToken cancellationToken) =>
        helpdesk.CurrentOrNull() is { } current
            ? await targets.UninvitableAsync(admin, current, user, cancellationToken)
            : "the Helpdesk section of the policy can't be used";

    private static string? Blocker(AdminUserDetails user) =>
        user.IsCritical || user.Summary.IsProtected ? "Protected accounts can't be invited by link. Reset their password instead."
        : !user.Summary.Enabled ? "The account is disabled. Enable it first."
        : null;

    [LoggerMessage(EventId = 7025, Level = LogLevel.Information, Message = "Admin {Admin} cancelled the set-password link for {Target}.")]
    private static partial void LogCancelled(ILogger logger, string admin, string target);

    [LoggerMessage(EventId = 7022, Level = LogLevel.Warning, Message = "Admin {Admin} made an invite link for {Target}; it works until {ExpiresAt:u}.")]
    private static partial void LogIssued(ILogger logger, string admin, string target, DateTimeOffset expiresAt);

    [LoggerMessage(EventId = 7023, Level = LogLevel.Warning, Message = "Admin {Admin} couldn't make an invite link for {Target}: {Reason}")]
    private static partial void LogRefused(ILogger logger, string admin, string target, string reason);
}

/// <summary><see cref="AdminInviteOperations.Create"/>.</summary>
public sealed class AdminInviteOperation(AdminInvites invites) : IDirectoryWriteOperation
{
    public string Name => AdminInviteOperations.Create;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? invites.CreateAsync(request, input, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}

/// <summary><see cref="AdminInviteOperations.Cancel"/>.</summary>
public sealed class AdminInviteCancelOperation(AdminInvites invites) : IBrokerOperation
{
    public string Name => AdminInviteOperations.Cancel;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? invites.CancelAsync(request, input, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}
