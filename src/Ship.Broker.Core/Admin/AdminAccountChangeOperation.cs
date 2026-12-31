using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminAccountOperations.Change"/>: applies the Account tab's changes as the admin. Attribute changes go in one
/// LDAP modify; account options are swapped bit by bit on the exact value read (delete it, add the new one, which Active
/// Directory refuses if it changed meanwhile), then read again, checked again (critical, protected) and retried a few
/// times. "User cannot change password" is a change to the account's permissions, made after the attributes.
/// </summary>
public sealed partial class AdminAccountChangeOperation(
    AdminObjectActions actions, AdminObjects objects, AdminAccountTabs tabs, IAdminAccountDirectory accounts, ILogger<AdminAccountChangeOperation> logger) : IDirectoryWriteOperation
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
        var (entered, state, refusal) = await actions.EnterAsync(request, input.Session, target, action, needsRecentSignIn: false, ownAccountTab: true, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        var admin = entered!;
        if (state!.Details.Summary.Kind != AdminObjectKind.User)
        {
            return actions.Refuse(request, admin, action, state, AdminErrorCodes.WrongKind, "That isn't a user account.", "not a user");
        }

        // Expiry, logon hours, workstations and options like "disabled" could lock the admin out of their own account: with
        // self changes off they're not changed here at all, and with them on the lockout guards check the plan below.
        var self = AdminSelfChanges.IsSelf(admin, state.Id, state.Details.Sid);
        if (self && !actions.SelfChanges.Allowed)
        {
            return actions.Refuse(request, admin, action, state, AdminErrorCodes.SelfAction, AdminAccountTabs.SelfNote, "admin tried to change their own account settings");
        }

        AdminAccountTabs.Plan plan;
        IReadOnlyList<string> confirmed = [];

        // Part of the change was written: say so, and for the admin's own account record what was applied with the risks they
        // confirmed (event 7602), as a full success would.
        BrokerResponse PartlyDone(string message)
        {
            if (self)
            {
                actions.SelfChanges.Changed(admin, $"{action}, only partly applied: {message}", confirmed);
            }

            return Partial(request, admin, state, message);
        }
        var permissionsChanged = false;
        var attributesChanged = false;
        // A permissions write that was made but couldn't be read back to check it: saved, but not confirmed.
        var unverified = false;
        for (var attempt = 1; ; attempt++)
        {
            // After a conflict the account is read and checked again like the first time (it may have become critical, or
            // protected, meanwhile), and only then planned and written again.
            if (attempt > 1)
            {
                var reread = await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(state.Id), cancellationToken);
                var again = reread is null ? actions.Failed(request, admin, action, state, AdminChangeOutcome.NotFound)
                    : reread.Details.Summary.Kind != AdminObjectKind.User ? actions.Refuse(request, admin, action, reread, AdminErrorCodes.WrongKind, "That isn't a user account.", "not a user")
                    : await actions.CheckAsync(request, admin, reread, action, needsRecentSignIn: false, ownAccountTab: true, cancellationToken);
                if (again is not null)
                {
                    return permissionsChanged
                        ? PartlyDone("\"User cannot change password\" was turned off, but the other changes weren't saved because the account changed meanwhile. Reload and check the account.")
                        : again;
                }

                state = reread!;
            }

            if (await tabs.ReadAsync(admin, AdminTarget.FromGuid(state.Id), cancellationToken) is not { } read)
            {
                return permissionsChanged
                    ? PartlyDone("\"User cannot change password\" was turned off, but the account disappeared before the other changes.")
                    : actions.Failed(request, admin, action, state, AdminChangeOutcome.NotFound);
            }

            plan = AdminAccountTabs.PlanChange(read, input.Seen, input.Wanted);
            if (plan.Refusal is { } refused)
            {
                return permissionsChanged
                    ? PartlyDone("\"User cannot change password\" was turned off, but the other changes weren't saved because the account changed meanwhile. Reload and check the account.")
                    : actions.Refuse(request, admin, action, state, refused.Code, refused.Message, refused.Reason);
            }

            if (self)
            {
                // Checked on every attempt: the plan is worked out again on the account as read now.
                var (guarded, risks) = await actions.SelfChanges.AccountGuardAsync(admin, read, plan, input.ConfirmSelfLockout, cancellationToken);
                if (guarded is not null)
                {
                    return permissionsChanged
                        ? PartlyDone("\"User cannot change password\" was turned off, but the other changes weren't saved because the account changed meanwhile. Reload and check the account.")
                        : actions.Refuse(request, admin, action, state, guarded.Code, guarded.Message, guarded.Reason);
                }

                confirmed = risks;
            }

            action = $"change account settings ({string.Join(", ", plan.Changes)})";
            // Checked once, before anything is written: what needs it doesn't change between attempts, and a sign-in that
            // grows old during a retry mustn't hide that part of the change was already made.
            if (attempt == 1 && plan.NeedsRecentSignIn && await actions.CheckAsync(request, admin, state, action, needsRecentSignIn: true, ownAccountTab: true, cancellationToken) is { } stale)
            {
                return stale;
            }

            // Letting the user change their password again goes first, and turning it off last (below): if the permissions
            // can't be changed, the account never ends up having to change a password it isn't allowed to change. On every
            // attempt: the plan comes from a fresh read, so if someone denied it again meanwhile, it's allowed again first.
            if (plan.CannotChangePassword == false)
            {
                var allowed = await actions.ApplyAsync(admin, action, state,
                    () => accounts.SetCannotChangePasswordAsync(admin.Account, state.Id, cannotChange: false, cancellationToken));
                if (allowed == AdminChangeOutcome.Unsupported)
                {
                    // Nothing was written: must change at next logon (or anything else) isn't set on an account still denied.
                    return actions.Refuse(request, admin, action, state, AdminErrorCodes.ValueRejected, UnsupportedPermissions,
                        "the account's permissions deny changing the password in a way SHIP doesn't change (inherited, or with other rights)");
                }

                if (allowed == AdminChangeOutcome.Unverified)
                {
                    // Written, but not confirmed: "must change at next logon" or anything else isn't set on top of a permission
                    // that may not be what SHIP wrote.
                    if (plan.Modifications.Count > 0)
                    {
                        return PartlyDone("\"User cannot change password\" was turned off, but SHIP couldn't read the account's permissions back to check it, so the other changes weren't saved. Reload and check the account.");
                    }

                    unverified = true;
                }
                else if (allowed != AdminChangeOutcome.Done)
                {
                    return actions.Failed(request, admin, action, state, allowed);
                }

                permissionsChanged = true;
            }

            if (plan.Modifications.Count == 0)
            {
                break;
            }

            var outcome = await actions.ApplyAsync(admin, action, state,
                () => objects.Directory.ModifyAsync(admin.Account, state.Id, plan.Modifications, permissive: false, cancellationToken));
            if (outcome == AdminChangeOutcome.Done)
            {
                attributesChanged = true;
                break;
            }

            if (outcome != AdminChangeOutcome.Conflict || attempt >= MaxAttempts)
            {
                return permissionsChanged
                    ? PartlyDone($"\"User cannot change password\" was turned off, but the other changes weren't saved: {Describe(outcome)}. Reload and check the account.")
                    : actions.Failed(request, admin, action, state, outcome);
            }
        }

        if (plan.CannotChangePassword == true)
        {
            var outcome = await actions.ApplyAsync(admin, action, state,
                () => accounts.SetCannotChangePasswordAsync(admin.Account, state.Id, cannotChange: true, cancellationToken));
            unverified |= outcome == AdminChangeOutcome.Unverified;
            if (outcome is not (AdminChangeOutcome.Done or AdminChangeOutcome.Unverified))
            {
                return attributesChanged
                    ? PartlyDone($"The other changes were saved, but \"User cannot change password\" wasn't: {Describe(outcome)}.")
                    : actions.Failed(request, admin, action, state, outcome);
            }
        }
        actions.Done(admin, action, state);
        if (self)
        {
            actions.SelfChanges.Changed(admin, action, confirmed);
        }

        if (plan.Weakened.Count > 0)
        {
            LogWeakened(logger, admin.Account.SamAccountName, state.Label, string.Join(", ", plan.Weakened));
        }

        if (unverified)
        {
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.SavedButUnreadable,
                "The change was saved, but SHIP couldn't read the account's permissions back to check \"User cannot change password\". Reload the page to see it.");
        }

        // The change is made: if it can't be read back now, say it was saved rather than that it failed (or isn't there).
        AdminAccountTab? updated;
        try
        {
            updated = (await tabs.ReadAsync(admin, AdminTarget.FromGuid(state.Id), cancellationToken))?.Tab;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            updated = null;
        }

        return updated is not null
            ? BrokerResponse.Ok(request.Id, updated)
            : BrokerResponse.Fail(request.Id, AdminErrorCodes.SavedButUnreadable, "The change was saved, but SHIP couldn't read it back. Reload the page to see it.");
    }

    private BrokerResponse Partial(BrokerRequest request, AdminSession admin, AdminObjectState state, string message)
    {
        LogPartial(logger, admin.Account.SamAccountName, state.Label, message);
        return BrokerResponse.Fail(request.Id, AdminErrorCodes.PartiallyApplied, message);
    }

    private const string UnsupportedPermissions =
        "This account's permissions deny changing the password in a way SHIP doesn't change (an inherited entry, or one that covers other rights too). Nothing was changed. Use ADUC's Security tab for it.";

    private static string Describe(AdminChangeOutcome outcome) => outcome switch
    {
        AdminChangeOutcome.Unsupported => UnsupportedPermissions,
        AdminChangeOutcome.AccessDenied => "Active Directory says you don't have permission",
        AdminChangeOutcome.Conflict => "the account kept changing while SHIP saved it",
        AdminChangeOutcome.ValueRejected => "Active Directory refused a value",
        AdminChangeOutcome.NotFound => "the account disappeared",
        _ => "the directory reported an error (the broker's event log has the details)",
    };

    /// <summary>
    /// The shape of an account state from the portal. What the admin wants is bounded more tightly (the plan checks the values
    /// that change); what they saw, and logon hours left as they are, can be anything the directory holds.
    /// </summary>
    private static bool IsValid(AdminAccountState? state, bool strict)
    {
        if (state is not { Options: not null, Workstations: { } workstations } ||
            workstations.Count > (strict ? Ship.Core.Directory.AccountRestrictions.MaxWorkstations : MaxSeenValues) ||
            workstations.Any(name => name is not { Length: > 0 and <= MaxSeenLength } || name.Any(char.IsControl)))
        {
            return false;
        }

        return state.LogonHours is null || (state.LogonHours.Length <= MaxSeenLength && state.LogonHours.All(Uri.IsHexDigit));
    }

    [LoggerMessage(EventId = 7401, Level = LogLevel.Warning, Message = "Admin {Admin} made {Target} easier to attack: {Options}.")]
    private static partial void LogWeakened(ILogger logger, string admin, string target, string options);

    [LoggerMessage(EventId = 7402, Level = LogLevel.Warning, Message = "Admin {Admin}: account settings for {Target} only partly applied: {What}")]
    private static partial void LogPartial(ILogger logger, string admin, string target, string what);
}
