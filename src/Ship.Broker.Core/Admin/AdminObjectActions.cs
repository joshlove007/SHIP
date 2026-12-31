using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The shared path of every change to groups, computers and attributes: admin check, target lookup as the admin, the
/// critical-object, protected-account and recent sign-in rules, and one audit event for each outcome. The events name the
/// admin, the action, the object and (for attribute changes) the attribute names, never values.
/// </summary>
public sealed partial class AdminObjectActions(AdminGate gate, AdminObjects objects, AdminSelfChanges selfChanges, ILogger<AdminObjectActions> logger)
{
    public AdminGate Gate => gate;

    /// <summary>The rule for admins changing their own account in the user tabs.</summary>
    public AdminSelfChanges SelfChanges => selfChanges;

    /// <summary>The admin and the target, once every shared rule passed; otherwise the refusal to send back.</summary>
    public sealed record Entered(AdminSession? Admin, AdminObjectState? Target, BrokerResponse? Refusal);

    /// <summary>
    /// Checks the session, reads the target as the admin and applies the shared rules: SHIP never changes critical objects,
    /// changes to protected accounts can be turned off and need a recent sign-in, and so does anything
    /// <paramref name="needsRecentSignIn"/>.
    /// </summary>
    public Task<Entered> EnterAsync(
        BrokerRequest request, SessionRequest? session, AdminTarget target, string action, bool needsRecentSignIn, CancellationToken cancellationToken) =>
        EnterAsync(request, session, target, action, needsRecentSignIn, ownAccountTab: false, cancellationToken);

    /// <summary>
    /// The same, for a change from a user's Account, Organization or All attributes tab (<paramref name="ownAccountTab"/>), where
    /// the admin's own account follows <see cref="AdminSelfChanges"/>.
    /// </summary>
    public async Task<Entered> EnterAsync(
        BrokerRequest request, SessionRequest? session, AdminTarget target, string action, bool needsRecentSignIn, bool ownAccountTab, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(target);
        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return new Entered(null, null, refusal);
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return new Entered(admin, null, unavailable);
        }

        if (await objects.ReadAsync(admin.Account, target, cancellationToken) is not { } state)
        {
            LogRefused(logger, admin.Account.SamAccountName, action, target.ToString(), "no such object, or not visible to the admin");
            return new Entered(admin, null, NotFound(request));
        }

        return new Entered(admin, state, await CheckAsync(request, admin, state, action, needsRecentSignIn, ownAccountTab, cancellationToken));
    }

    /// <summary>
    /// The shared rules for one object the change touches (the target, or a group or member along the way); null when they
    /// pass. With <paramref name="ownAccountTab"/> (a change from a user's Account, Organization or All attributes tab), the
    /// admin's own account may be changed when <see cref="AdminSelfChanges.Allowed"/> even if it's protected and the policy
    /// doesn't allow changes to protected accounts. A change to a protected object, to the admin's own account or to an account in the admin group always needs a recent
    /// sign-in, whatever <see cref="AdminPolicy.RequireFreshSignIn"/> says.
    /// </summary>
    public async Task<BrokerResponse?> CheckAsync(
        BrokerRequest request, AdminSession admin, AdminObjectState state, string action, bool needsRecentSignIn, bool ownAccountTab, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        if (state.Details.IsCritical)
        {
            return Refuse(request, admin, action, state, AdminErrorCodes.ProtectedAccount,
                "SHIP never changes this object. It's critical to the domain (for example krbtgt, a domain controller or a system container).", "critical object");
        }

        var isProtected = state.Details.Summary.IsProtected;
        var self = ownAccountTab && selfChanges.Applies(admin, state.Id, state.Details.Sid);
        if (isProtected && !self && !gate.Policy.AllowProtectedAccounts)
        {
            return Refuse(request, admin, action, state, AdminErrorCodes.ProtectedAccount,
                "Changes to protected accounts and groups (such as Domain Admins) are turned off on this broker.",
                "protected object (adminCount=1) and the policy doesn't allow it");
        }

        var always = isProtected || AdminSelfChanges.IsSelf(admin, state.Details.Summary.Kind, state.Id, state.Details.Sid) ||
            await gate.StaleForAdminAccountAsync(admin, state.Details.Summary.Kind, state.Details.Sid, cancellationToken);
        return (always ? !gate.HasStrictRecentSignIn(admin) : needsRecentSignIn && !gate.HasRecentSignIn(admin))
            ? Refuse(request, admin, action, state, AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.",
                admin.Ticket.SignedInAt is { } signedIn
                    ? $"signed in {signedIn:u}, longer ago than the policy allows for this action"
                    : "the session's sign-in time is unknown (Entra didn't send auth_time), so it doesn't count as recent")
            : null;
    }

    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, AdminObjectState state, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        // However many objects the request read before, its event names this one.
        Operations.AuditScope.AddPrimaryTarget(state.Id, state.Details.Sid);
        LogRefused(logger, admin.Account.SamAccountName, action, state.Label, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    public void Done(AdminSession admin, string action, AdminObjectState state)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        Operations.AuditScope.AddPrimaryTarget(state.Id, state.Details.Sid);
        LogDone(logger, admin.Account.SamAccountName, action, state.Label);
    }

    /// <summary>The response for a change that didn't go through, logged as a refusal.</summary>
    public BrokerResponse Failed(BrokerRequest request, AdminSession admin, string action, AdminObjectState state, AdminChangeOutcome outcome) => outcome switch
    {
        AdminChangeOutcome.NotFound => Refuse(request, admin, action, state, AdminErrorCodes.NotFound, "That object doesn't exist anymore, or you can't see it.", "the object disappeared before the change"),
        AdminChangeOutcome.AccessDenied => Refuse(request, admin, action, state, AdminErrorCodes.AccessDenied, "Active Directory says you don't have permission to do that.", "Active Directory denied access"),
        AdminChangeOutcome.Conflict => Refuse(request, admin, action, state, AdminErrorCodes.ChangedMeanwhile, "It changed since you opened it. Reload and try again.", "the object changed meanwhile"),
        AdminChangeOutcome.ValueRejected => Refuse(request, admin, action, state, AdminErrorCodes.ValueRejected,
            "Active Directory refused a value. Check it fits what the attribute expects.", "Active Directory refused a value"),
        _ => Refuse(request, admin, action, state, BrokerErrorCodes.BrokerError, "The directory couldn't make the change. The broker's event log has the details.", "the directory reported an error"),
    };

    /// <summary>Runs the directory change, logging a refusal (and passing the exception on) when the call itself fails.</summary>
    public async Task<AdminChangeOutcome> ApplyAsync(AdminSession admin, string action, AdminObjectState state, Func<Task<AdminChangeOutcome>> change)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(change);
        try
        {
            return await change();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogRefused(logger, admin.Account.SamAccountName, action, state.Label, "the directory call failed: " + ex.GetType().Name);
            throw;
        }
    }

    internal static BrokerResponse NotFound(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, AdminErrorCodes.NotFound, "That object doesn't exist, or you can't see it.");

    [LoggerMessage(EventId = 7101, Level = LogLevel.Information, Message = "Admin {Admin}: {Action} on {Target} succeeded.")]
    private static partial void LogDone(ILogger logger, string admin, string action, string target);

    [LoggerMessage(EventId = 7102, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} on {Target} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string target, string reason);
}
