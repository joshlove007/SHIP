using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Offboarding and Lock down (<see cref="AdminOffboardOperations"/>). Each step is the console's own operation, called with
/// the admin's session, so it has that operation's checks, runs as the admin and records its own event: disable, a random
/// password nobody sees, reset the authenticator app, clear security questions, then record and remove groups, then move.
/// Disabling comes first and everything stops when it's refused. After that the rest always runs to the end and is reported,
/// whatever fails or whoever stops waiting.
/// </summary>
public sealed partial class AdminOffboard(
    AdminActions actions, AdminObjects objects, AdminSetEnabledOperation setEnabled, AdminResetPasswordOperation resetPassword,
    AdminResetAuthenticatorOperation resetAuthenticator, Passkeys.AdminRemovePasskeysOperation removePasskeys,
    AdminClearQuestionsOperation clearQuestions, AdminMembershipChangeOperation membership,
    AdminMoveOperation move, AdminGate gate, Authenticators authenticators, SecurityQuestions questions, PushDestinations push,
    PushChannelAccess pushAccess, AdminGroupRoutes routes, OffboardStore store, IOptionsMonitor<HelpdeskPolicy> helpdesk, ILogger<AdminOffboard> logger)
{
    private const string NotRecordable = "SHIP can't read or write its record of removed groups. Check the broker's log, or leave the groups.";

    private sealed record Target(AdminSession Admin, AdminUserDetails User);

    public async Task<BrokerResponse> PreviewAsync(BrokerRequest request, AdminUserRequest input, CancellationToken cancellationToken)
    {
        var (target, refusal) = await EnterAsync(request, input.Session, input.Target, cancellationToken);
        if (target is null)
        {
            return refusal!;
        }

        var (admin, user) = target;
        IReadOnlyList<AdminOffboardGroup> groups = [];
        IReadOnlyList<AdminOffboardGroup> recorded = [];
        string? groupsProblem = null;
        if (!objects.IsAvailable)
        {
            groupsProblem = AdminObjects.UnavailableMessage;
        }
        else if (await ReadGroupsAsync(admin, user, cancellationToken) is var (found, problem))
        {
            groups = found;
            groupsProblem = problem;
            if (Recorded(user) is { } ids)
            {
                recorded = await RecordedGroupsAsync(admin, ids, cancellationToken);
            }
            else
            {
                groupsProblem ??= NotRecordable;
            }
        }

        return BrokerResponse.Ok(request.Id, new AdminOffboardPreview(
            user, Blocker(admin, user), groups, groupsProblem, recorded, objects.IsAvailable,
            authenticators.PolicyOrNull is { Enabled: true }, questions.PolicyOrNull is { Enabled: true }, pushAccess.Policy.Enabled.Any(), RemovesPasskeys: true));
    }

    public async Task<BrokerResponse> ApplyAsync(BrokerRequest request, AdminOffboardRequest input, CancellationToken cancellationToken)
    {
        var (target, refusal) = await EnterAsync(request, input.Session, input.Target, cancellationToken);
        if (target is null)
        {
            return refusal!;
        }

        var (admin, user) = target;
        if (Refused(request, admin, user) is { } blocked)
        {
            return blocked;
        }

        if ((input.RemoveGroups || input.MoveTo is not null) && !objects.IsAvailable)
        {
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ObjectsUnavailable, AdminObjects.UnavailableMessage);
        }

        var id = user.Summary.Id.ToString("D");
        var steps = new List<AdminOffboardStep>();
        var disabled = await CallAsync(setEnabled, AdminOperations.SetEnabled, new AdminSetEnabledRequest(input.Session, id, false), request, cancellationToken);
        if (!disabled.Success)
        {
            return BrokerResponse.Fail(request.Id, disabled.ErrorCode!, disabled.ErrorMessage!);
        }

        steps.Add(new(AdminOffboardSteps.Disable, true, "The account is disabled."));

        // The account is disabled: from here everything runs, each step on its own, so what happened is always reported.
        var finish = CancellationToken.None;
        await TryStepAsync(steps, AdminOffboardSteps.Password, async () => steps.Add(Step(AdminOffboardSteps.Password, "Set a random password that nobody knows.",
            await CallAsync(resetPassword, AdminOperations.ResetPassword,
                new AdminPasswordResetRequest(input.Session, id, RandomPassword(), MustChangeAtNextSignIn: false, Unlock: false), request, finish))));

        if (authenticators.PolicyOrNull is { Enabled: true })
        {
            await TryStepAsync(steps, AdminOffboardSteps.Authenticator, async () => steps.Add(Step(AdminOffboardSteps.Authenticator, "Removed the authenticator app and recovery codes.",
                await CallAsync(resetAuthenticator, AdminOperations.ResetAuthenticator, new AdminUserRequest(input.Session, id), request, finish))));
        }

        // With passkeys on or off: stored ones would come back when they're turned on.
        await TryStepAsync(steps, AdminOffboardSteps.Passkeys, async () => steps.Add(Step(AdminOffboardSteps.Passkeys, "Removed their passkeys.",
            await CallAsync(removePasskeys, AdminOperations.RemovePasskeys, new AdminUserRequest(input.Session, id), request, finish))));

        if (questions.PolicyOrNull is { Enabled: true })
        {
            await TryStepAsync(steps, AdminOffboardSteps.Questions, async () => steps.Add(Step(AdminOffboardSteps.Questions, "Cleared the security questions.",
                await CallAsync(clearQuestions, AdminOperations.ClearQuestions, new AdminUserRequest(input.Session, id), request, finish))));
        }

        if (pushAccess.Policy.Enabled.Any())
        {
            await TryStepAsync(steps, AdminOffboardSteps.Push, async () =>
            {
                var cleared = await push.SaveAsync(AdminActions.ToAccount(user), null, finish);
                steps.Add(new(AdminOffboardSteps.Push, cleared, cleared ? "Removed the push channel." : "The push channel couldn't be removed."));
            });
        }

        if (input.RemoveGroups)
        {
            await TryStepAsync(steps, AdminOffboardSteps.Groups, () => RemoveGroupsAsync(request, input, admin, user, steps, finish));
        }

        if (input.MoveTo is { } destination)
        {
            await TryStepAsync(steps, AdminOffboardSteps.Move, async () =>
            {
                var moved = await CallAsync(move, AdminLifecycleOperations.Move, new AdminMoveRequest(input.Session, [id], destination), request, finish);
                var outcome = moved.Success && moved.PayloadAs<AdminLifecycleResult>()?.Objects is [var first, ..] ? first : null;
                steps.Add(new(AdminOffboardSteps.Move, outcome?.Done == true,
                    outcome?.Done == true ? "Moved the account." : "Not moved: " + (outcome?.ErrorMessage ?? moved.ErrorMessage)));
            });
        }

        LogDone(logger, admin.Account.SamAccountName, user.Summary.SamAccountName, steps.Count(step => step.Done), steps.Count);
        return BrokerResponse.Ok(request.Id, new AdminOffboardResult(user.Summary.Sid, user.Summary.SamAccountName, true, steps));
    }

    public async Task<BrokerResponse> RestoreAsync(BrokerRequest request, AdminOffboardRestoreRequest input, CancellationToken cancellationToken)
    {
        var (target, refusal) = await EnterAsync(request, input.Session, input.Target, cancellationToken);
        if (target is null)
        {
            return refusal!;
        }

        var (admin, user) = target;
        if (Refused(request, admin, user) is { } blocked)
        {
            return blocked;
        }

        if (!objects.IsAvailable)
        {
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ObjectsUnavailable, AdminObjects.UnavailableMessage);
        }

        if (Recorded(user) is not { Count: > 0 } recorded)
        {
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.NotFound, "No groups are recorded for this account.");
        }

        var seen = (input.Groups ?? []).ToHashSet();
        var left = recorded.ToList();
        var steps = new List<AdminOffboardStep>();
        var finish = CancellationToken.None;
        foreach (var id in recorded)
        {
            await TryStepAsync(steps, AdminOffboardSteps.Groups, async () =>
            {
                if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(id), finish) is not { Details.Summary.Kind: AdminObjectKind.Group } group)
                {
                    steps.Add(new(AdminOffboardSteps.Groups, false, $"A recorded group ({id:D}) no longer exists, or you can't see it."));
                    return;
                }

                var name = group.Details.Summary.Name;
                if (!seen.Contains(id))
                {
                    steps.Add(new(AdminOffboardSteps.Groups, false, $"{name} wasn't shown to you, so it was left. Open this again to add it."));
                }
                // Checked now, whatever it was when it was recorded: a click here never hands out admin or help desk rights.
                else if (await IsPrivilegedAsync(admin, group, finish))
                {
                    steps.Add(new(AdminOffboardSteps.Groups, false, $"{name} is a protected, admin or help desk group. Add it by hand if they should have it back."));
                }
                else if (await ChangeGroupAsync(request, input.Session, user, id, add: true, finish) is var outcome && outcome.Done)
                {
                    left.Remove(id);
                    steps.Add(new(AdminOffboardSteps.Groups, true, $"Added back to {name}."));
                }
                else
                {
                    steps.Add(new(AdminOffboardSteps.Groups, false, $"{name}: {outcome.ErrorMessage}"));
                }
            });
        }

        // Only what couldn't be added back stays recorded, to try again.
        await TryStepAsync(steps, AdminOffboardSteps.Record, () =>
        {
            store.Write(user.Summary.Id, left);
            return Task.CompletedTask;
        });
        return BrokerResponse.Ok(request.Id, new AdminOffboardResult(user.Summary.Sid, user.Summary.SamAccountName, !user.Summary.Enabled, steps));
    }

    // The group itself, or anything it is nested in: membership of a group inside the admin or a help desk group gives the
    // same rights. A walk that can't be finished counts as privileged.
    private async Task<bool> IsPrivilegedAsync(AdminSession admin, AdminObjectState group, CancellationToken cancellationToken)
    {
        var summary = group.Details.Summary;
        return summary.IsProtected || (group.Details.Sid is { } sid && RecoveryEligibility.IsProtectedGroup(sid)) ||
               gate.Policy.IsAdminGroup(summary.SamAccountName, group.Entry.DistinguishedName) ||
               helpdesk.CurrentValue.Groups.Any(name => new[] { summary.Name, summary.SamAccountName, group.Details.Sid, group.Entry.DistinguishedName }
                   .Contains(name?.Trim(), StringComparer.OrdinalIgnoreCase)) ||
               await routes.AddsAdminsAsync(admin, group, cancellationToken) ||
               await routes.LeadsToAsync(admin, group, helpdesk.CurrentValue.Groups, cancellationToken);
    }

    private async Task TryStepAsync(List<AdminOffboardStep> steps, string step, Func<Task> work)
    {
        try
        {
            await work();
        }
#pragma warning disable CA1031 // Whatever fails, the other steps run and the admin gets the report.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogStepFailed(logger, ex, step);
            steps.Add(new(step, false, "Not done: something went wrong. The broker's log has the details."));
        }
    }

    // Null when the record can't be read.
    private IReadOnlyList<Guid>? Recorded(AdminUserDetails user)
    {
        try
        {
            return store.Read(user.Summary.Id);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            LogStepFailed(logger, ex, AdminOffboardSteps.Record);
            return null;
        }
    }

    private async Task<(Target? Target, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, string? targetText, CancellationToken cancellationToken)
    {
        if (AdminTarget.Parse(targetText) is not { } target)
        {
            return (null, BrokerRequests.InvalidRequest(request));
        }

        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, refusal);
        }

        return await actions.ReadUserAsync(admin, target, cancellationToken) is { } user
            ? (new Target(admin, user), null)
            : (null, AdminActions.NotFound(request));
    }

    private string? Blocker(AdminSession admin, AdminUserDetails user) =>
        user.IsCritical ? "SHIP never changes the krbtgt account."
        : user.Summary.IsProtected && !gate.Policy.AllowProtectedAccounts ? "Changes to protected accounts are turned off on this broker."
        : AdminSelfChanges.IsSelf(admin, user.Summary.Id, user.Summary.Sid) ? "You can't do this to your own account. Ask another admin."
        : null;

    // Everything is checked for a recent sign-in up front, so a step part-way never asks for one and leaves it half done.
    private BrokerResponse? Refused(BrokerRequest request, AdminSession admin, AdminUserDetails user)
    {
        var (code, message) = Blocker(admin, user) is { } blocker
            ? (AdminSelfChanges.IsSelf(admin, user.Summary.Id, user.Summary.Sid) ? AdminErrorCodes.SelfAction : AdminErrorCodes.ProtectedAccount, blocker)
            : !gate.HasStrictRecentSignIn(admin) ? (AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.")
            : (null, string.Empty);
        if (code is null)
        {
            return null;
        }

        LogRefused(logger, admin.Account.SamAccountName, request.Operation, user.Summary.SamAccountName, message);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    private async Task<(IReadOnlyList<AdminOffboardGroup> Groups, string? Problem)> ReadGroupsAsync(
        AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken)
    {
        if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(user.Summary.Id), cancellationToken) is not { } state)
        {
            return ([], "SHIP couldn't read the account's groups.");
        }

        var groups = new List<AdminOffboardGroup>();
        string? problem = state.Details.MemberOfTruncated ? "The account is in more groups than SHIP reads, so it won't remove any." : null;
        foreach (var link in state.Details.MemberOf)
        {
            if (link.Id is { } linked && await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(linked), cancellationToken) is { } group)
            {
                groups.Add(new(group.Id, group.Details.Summary.Name));
            }
            else
            {
                problem ??= $"SHIP couldn't read the group {link.Name}, so it couldn't record it.";
            }
        }

        return (groups, problem);
    }

    private async Task<IReadOnlyList<AdminOffboardGroup>> RecordedGroupsAsync(
        AdminSession admin, IReadOnlyList<Guid> recorded, CancellationToken cancellationToken)
    {
        var groups = new List<AdminOffboardGroup>();
        foreach (var id in recorded)
        {
            groups.Add(await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(id), cancellationToken) is { } group
                ? new(group.Id, group.Details.Summary.Name)
                : new(id, $"A group that can't be read ({id:D})"));
        }

        return groups;
    }

    private async Task RemoveGroupsAsync(
        BrokerRequest request, AdminOffboardRequest input, AdminSession admin, AdminUserDetails user, List<AdminOffboardStep> steps,
        CancellationToken cancellationToken)
    {
        var (groups, problem) = await ReadGroupsAsync(admin, user, cancellationToken);
        if (problem is not null || Recorded(user) is not { } recorded)
        {
            steps.Add(new(AdminOffboardSteps.Groups, false, "No groups were removed. " + (problem ?? NotRecordable)));
            return;
        }

        // Only the groups the admin was shown are removed.
        var seen = (input.Groups ?? []).ToHashSet();
        foreach (var added in groups.Where(group => !seen.Contains(group.Id)))
        {
            steps.Add(new(AdminOffboardSteps.Groups, false, $"{added.Name} was added after you looked, so it was left. Open this again to remove it."));
        }

        groups = [.. groups.Where(group => seen.Contains(group.Id))];
        if (groups.Count == 0)
        {
            steps.Add(new(AdminOffboardSteps.Groups, true, "No groups to remove."));
            return;
        }

        // Recorded first: whatever happens next, what was removed can be added back.
        store.Write(user.Summary.Id, [.. recorded, .. groups.Select(group => group.Id)]);
        steps.Add(new(AdminOffboardSteps.Record, true, "Recorded the groups, so they can be added back."));
        foreach (var group in groups)
        {
            await TryStepAsync(steps, AdminOffboardSteps.Groups, async () =>
            {
                var outcome = await ChangeGroupAsync(request, input.Session, user, group.Id, add: false, cancellationToken);
                steps.Add(new(AdminOffboardSteps.Groups, outcome.Done, outcome.Done ? $"Removed from {group.Name}." : $"{group.Name}: {outcome.ErrorMessage}"));
            });
        }
    }

    // One group a time, so one that's refused doesn't stop the others.
    private async Task<AdminMembershipOutcome> ChangeGroupAsync(
        BrokerRequest request, SessionRequest session, AdminUserDetails user, Guid group, bool add, CancellationToken cancellationToken)
    {
        var response = await CallAsync(membership, AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [group.ToString("D")], [user.Summary.Id.ToString("D")], add), request, cancellationToken);
        return response.Success && response.PayloadAs<AdminMembershipChangeResult>()?.Groups is [var outcome]
            ? outcome
            : new AdminMembershipOutcome(group, group.ToString("D"), false, response.ErrorCode, response.ErrorMessage);
    }

    private static Task<BrokerResponse> CallAsync<T>(
        IBrokerOperation operation, string name, T payload, BrokerRequest outer, CancellationToken cancellationToken) =>
        operation.HandleAsync(outer with { Operation = name, Payload = JsonSerializer.SerializeToElement(payload, ChannelProtocol.JsonOptions) }, cancellationToken);

    private static AdminOffboardStep Step(string step, string done, BrokerResponse response) =>
        new(step, response.Success, response.Success ? done : response.ErrorMessage ?? "Not done.");

    // Long, from every class, and never returned or logged, so no domain password rule refuses it and nobody knows it.
    private static string RandomPassword() =>
        "aA1!" + RandomNumberGenerator.GetString("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%+-=?", 44);

    [LoggerMessage(EventId = 7020, Level = LogLevel.Warning, Message = "Admin {Admin} offboarded or locked down {Target}: {Done} of {Total} steps done.")]
    private static partial void LogDone(ILogger logger, string admin, string target, int done, int total);

    [LoggerMessage(EventId = 7024, Level = LogLevel.Error, Message = "Offboard step {Step} failed.")]
    private static partial void LogStepFailed(ILogger logger, Exception exception, string step);

    [LoggerMessage(EventId = 7021, Level = LogLevel.Warning, Message = "Admin {Admin}: {Operation} for {Target} refused: {Reason}")]
    private static partial void LogRefused(ILogger logger, string admin, string operation, string target, string reason);
}

/// <summary><see cref="AdminOffboardOperations.Preview"/>.</summary>
public sealed class AdminOffboardPreviewOperation(AdminOffboard offboard) : IBrokerOperation
{
    public string Name => AdminOffboardOperations.Preview;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? offboard.PreviewAsync(request, input, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}

/// <summary><see cref="AdminOffboardOperations.Apply"/>.</summary>
public sealed class AdminOffboardApplyOperation(AdminOffboard offboard) : IDirectoryWriteOperation
{
    public string Name => AdminOffboardOperations.Apply;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminOffboardRequest>(request, out var input)
            ? offboard.ApplyAsync(request, input, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}

/// <summary><see cref="AdminOffboardOperations.Restore"/>.</summary>
public sealed class AdminOffboardRestoreOperation(AdminOffboard offboard) : IDirectoryWriteOperation
{
    public string Name => AdminOffboardOperations.Restore;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminOffboardRestoreRequest>(request, out var input)
            ? offboard.RestoreAsync(request, input, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}
