using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminAccountOperations.Change"/>: applies the Account tab's changes as the admin. Attribute changes go in one
/// LDAP modify; account options are swapped bit by bit on the exact value read (delete it, add the new one, which Active
/// Directory refuses if it changed meanwhile), read again and retried a few times. "User cannot change password" is a
/// change to the account's permissions, made after the attributes.
/// </summary>
public sealed partial class AdminAccountChangeOperation(
    AdminObjectActions actions, AdminObjects objects, AdminAccountTabs tabs, IAdminAccountDirectory accounts, ILogger<AdminAccountChangeOperation> logger) : IBrokerOperation
{
    /// <summary>How often a change is tried when the account changed between reading and writing it.</summary>
    public const int MaxAttempts = 3;

    // Bounds for what the portal sends back of the account as it read it (any value the directory may hold).
    private const int MaxSeenValues = 1024;
    private const int MaxSeenLength = 1024;

    public string Name => AdminAccountOperations.Change;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminAccountChangeRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target ||
            !IsValid(input.Seen, strict: false) || !IsValid(input.Wanted, strict: true))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var action = "change account settings";
        var (admin, state, refusal) = await actions.EnterAsync(request, input.Session, target, action, needsRecentSignIn: false, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (state!.Details.Summary.Kind != AdminObjectKind.User)
        {
            return actions.Refuse(request, admin!, action, state, AdminErrorCodes.WrongKind, "That isn't a user account.", "not a user");
        }

        // Expiry, logon hours, workstations and options like "disabled" could lock the admin out of their own account.
        if (string.Equals(state.Details.Sid, admin!.Account.Sid, StringComparison.OrdinalIgnoreCase))
        {
            return actions.Refuse(request, admin, action, state, AdminErrorCodes.SelfAction, AdminAccountTabs.SelfNote, "admin tried to change their own account settings");
        }

        AdminAccountTabs.Plan plan;
        for (var attempt = 1; ; attempt++)
        {
            if (await tabs.ReadAsync(admin, AdminTarget.FromGuid(state.Id), cancellationToken) is not { } read)
            {
                return actions.Failed(request, admin, action, state, AdminChangeOutcome.NotFound);
            }

            plan = AdminAccountTabs.PlanChange(read, input.Seen, input.Wanted);
            if (plan.Refusal is { } refused)
            {
                return actions.Refuse(request, admin, action, state, refused.Code, refused.Message, refused.Reason);
            }

            action = $"change account settings ({string.Join(", ", plan.Changes)})";
            if (plan.NeedsRecentSignIn && actions.Check(request, admin, state, action, needsRecentSignIn: true) is { } stale)
            {
                return stale;
            }

            if (plan.Modifications.Count == 0)
            {
                break;
            }

            var outcome = await actions.ApplyAsync(admin, action, state,
                () => objects.Directory.ModifyAsync(admin.Account, state.Id, plan.Modifications, permissive: false, cancellationToken));
            if (outcome == AdminChangeOutcome.Done)
            {
                break;
            }

            if (outcome != AdminChangeOutcome.Conflict || attempt >= MaxAttempts)
            {
                return actions.Failed(request, admin, action, state, outcome);
            }
        }

        if (plan.CannotChangePassword is { } cannotChange)
        {
            var outcome = await actions.ApplyAsync(admin, action, state,
                () => accounts.SetCannotChangePasswordAsync(admin.Account, state.Id, cannotChange, cancellationToken));
            if (outcome != AdminChangeOutcome.Done)
            {
                if (plan.Modifications.Count == 0)
                {
                    return actions.Failed(request, admin, action, state, outcome);
                }

                LogPartial(logger, admin.Account.SamAccountName, state.Label, outcome.ToString());
                return BrokerResponse.Fail(request.Id, AdminErrorCodes.PartiallyApplied, outcome == AdminChangeOutcome.AccessDenied
                    ? "The other changes were saved, but \"User cannot change password\" wasn't: Active Directory says you don't have permission to change this account's permissions."
                    : "The other changes were saved, but \"User cannot change password\" wasn't. The broker's event log has the details.");
            }
        }

        actions.Done(admin, action, state);
        if (plan.Weakened.Count > 0)
        {
            LogWeakened(logger, admin.Account.SamAccountName, state.Label, string.Join(", ", plan.Weakened));
        }

        return await tabs.ReadAsync(admin, AdminTarget.FromGuid(state.Id), cancellationToken) is { } updated
            ? BrokerResponse.Ok(request.Id, updated.Tab)
            : AdminObjectActions.NotFound(request);
    }

    /// <summary>
    /// The shape of an account state from the portal. What the admin wants must be well formed (the plan checks the values);
    /// what they saw only needs to be bounded, since it can be anything the directory holds.
    /// </summary>
    private static bool IsValid(AdminAccountState? state, bool strict)
    {
        if (state is not { Options: not null, Workstations: { } workstations } ||
            workstations.Count > (strict ? Ship.Core.Directory.AccountRestrictions.MaxWorkstations : MaxSeenValues) ||
            workstations.Any(name => name is not { Length: > 0 and <= MaxSeenLength } || name.Any(char.IsControl)))
        {
            return false;
        }

        return state.LogonHours is null ||
               (strict ? Ship.Core.Directory.AccountRestrictions.IsLogonHours(state.LogonHours) : state.LogonHours.Length <= MaxSeenLength && state.LogonHours.All(Uri.IsHexDigit));
    }

    [LoggerMessage(EventId = 7401, Level = LogLevel.Warning, Message = "Admin {Admin} made {Target} easier to attack: {Options}.")]
    private static partial void LogWeakened(ILogger logger, string admin, string target, string options);

    [LoggerMessage(EventId = 7402, Level = LogLevel.Warning, Message = "Admin {Admin}: account settings for {Target} only partly applied: the attributes changed, but \"User cannot change password\" didn't ({Outcome}).")]
    private static partial void LogPartial(ILogger logger, string admin, string target, string outcome);
}
