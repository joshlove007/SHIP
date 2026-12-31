using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Offboarding and Lock down (<see cref="AdminOffboardOperations"/>). Each step is the console's own operation, called with
/// the admin's session, so it has that operation's checks, runs as the admin and records its own event: disable, a random
/// password nobody sees, reset the authenticator app, clear security questions, then record and remove groups, then move.
/// Disabling comes first and everything stops when it's refused.
/// </summary>
public sealed partial class AdminOffboard(
    AdminActions actions, AdminObjects objects, AdminSetEnabledOperation setEnabled, AdminResetPasswordOperation resetPassword,
    AdminResetAuthenticatorOperation resetAuthenticator, AdminClearQuestionsOperation clearQuestions, AdminMembershipChangeOperation membership,
    AdminMoveOperation move, AdminGate gate, Authenticators authenticators, SecurityQuestions questions, PushDestinations push,
    PushChannelAccess pushAccess, ILogger<AdminOffboard> logger)
{
    private const string NotRecordable =
        "SHIP records removed groups in the account's adminDescription attribute, which already holds something else (or can't hold them all). Clear it first, or leave the groups.";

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
        else if (await ReadGroupsAsync(admin, user, cancellationToken) is var (found, record, problem))
        {
            groups = [.. found.Select(group => new AdminOffboardGroup(group.Id, group.Name))];
            groupsProblem = problem;
            recorded = await RecordedGroupsAsync(admin, user, record, cancellationToken);
        }

        return BrokerResponse.Ok(request.Id, new AdminOffboardPreview(user, Blocker(admin, user), groups, groupsProblem, recorded, objects.IsAvailable));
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
        steps.Add(Step(AdminOffboardSteps.Password, "Set a random password that nobody knows.",
            await CallAsync(resetPassword, AdminOperations.ResetPassword,
                new AdminPasswordResetRequest(input.Session, id, RandomPassword(), MustChangeAtNextSignIn: false, Unlock: false), request, cancellationToken)));

        if (authenticators.PolicyOrNull is { Enabled: true })
        {
            steps.Add(Step(AdminOffboardSteps.Authenticator, "Removed the authenticator app and recovery codes.",
                await CallAsync(resetAuthenticator, AdminOperations.ResetAuthenticator, new AdminUserRequest(input.Session, id), request, cancellationToken)));
        }

        if (questions.PolicyOrNull is { Enabled: true })
        {
            steps.Add(Step(AdminOffboardSteps.Questions, "Cleared the security questions.",
                await CallAsync(clearQuestions, AdminOperations.ClearQuestions, new AdminUserRequest(input.Session, id), request, cancellationToken)));
        }

        if (pushAccess.Policy.Enabled.Any())
        {
            var cleared = await push.SaveAsync(AdminActions.ToAccount(user), null, cancellationToken);
            steps.Add(new(AdminOffboardSteps.Push, cleared, cleared ? "Removed the push channel." : "The push channel couldn't be removed."));
        }

        if (input.RemoveGroups)
        {
            await RemoveGroupsAsync(request, input.Session, admin, user, steps, cancellationToken);
        }

        if (input.MoveTo is { } destination)
        {
            var moved = await CallAsync(move, AdminLifecycleOperations.Move, new AdminMoveRequest(input.Session, [id], destination), request, cancellationToken);
            var outcome = moved.Success && moved.PayloadAs<AdminLifecycleResult>()?.Objects is [var first, ..] ? first : null;
            steps.Add(new(AdminOffboardSteps.Move, outcome?.Done == true,
                outcome?.Done == true ? "Moved the account." : "Not moved: " + (outcome?.ErrorMessage ?? moved.ErrorMessage)));
        }

        LogDone(logger, admin.Account.SamAccountName, user.Summary.SamAccountName, steps.Count(step => step.Done), steps.Count);
        return BrokerResponse.Ok(request.Id, new AdminOffboardResult(user.Summary.Sid, user.Summary.SamAccountName, true, steps));
    }

    public async Task<BrokerResponse> RestoreAsync(BrokerRequest request, AdminUserRequest input, CancellationToken cancellationToken)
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

        var value = await ReadRecordAsync(admin, user, cancellationToken);
        if (OffboardRecord.Parse(value) is not { Count: > 0 } entries)
        {
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.NotFound, "No groups are recorded on this account.");
        }

        var groups = new List<(string Entry, Guid Id)>();
        var left = new List<string>();
        var steps = new List<AdminOffboardStep>();
        foreach (var entry in entries)
        {
            if (OffboardRecord.Target(user.Summary.Sid, entry) is { } group &&
                await objects.ReadAsync(admin.Account, group, cancellationToken) is { Details.Summary.Kind: AdminObjectKind.Group } state)
            {
                groups.Add((entry, state.Id));
            }
            else
            {
                left.Add(entry);
                steps.Add(new(AdminOffboardSteps.Groups, false, $"A recorded group ({entry}) no longer exists, or you can't see it."));
            }
        }

        foreach (var outcome in await ChangeGroupsAsync(request, input.Session, user, groups.Select(group => group.Id), add: true, cancellationToken))
        {
            steps.Add(new(AdminOffboardSteps.Groups, outcome.Done, outcome.Done ? $"Added back to {outcome.Name}." : $"{outcome.Name}: {outcome.ErrorMessage}"));
            if (!outcome.Done)
            {
                left.Add(groups.First(group => group.Id == outcome.Group).Entry);
            }
        }

        // Only what couldn't be added back stays recorded, to try again.
        var written = await WriteRecordAsync(admin, user, value, left, CancellationToken.None);
        if (!written)
        {
            steps.Add(new(AdminOffboardSteps.Record, false, "The record on the account couldn't be updated."));
        }

        return BrokerResponse.Ok(request.Id, new AdminOffboardResult(user.Summary.Sid, user.Summary.SamAccountName, !user.Summary.Enabled, steps));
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

    private async Task<(IReadOnlyList<(Guid Id, string Name, string? Sid)> Groups, string? Record, string? Problem)> ReadGroupsAsync(
        AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken)
    {
        if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(user.Summary.Id), cancellationToken) is not { } state)
        {
            return ([], null, "SHIP couldn't read the account's groups.");
        }

        var groups = new List<(Guid, string, string?)>();
        string? problem = state.Details.MemberOfTruncated ? "The account is in more groups than SHIP reads, so it won't remove any." : null;
        foreach (var link in state.Details.MemberOf)
        {
            if (link.Id is { } linked && await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(linked), cancellationToken) is { } group)
            {
                groups.Add((group.Id, group.Details.Summary.Name, group.Details.Sid));
            }
            else
            {
                problem ??= $"SHIP couldn't read the group {link.Name}, so it couldn't record it.";
            }
        }

        var record = await ReadRecordAsync(admin, user, cancellationToken);
        var entries = OffboardRecord.Parse(record);
        if (entries is null || OffboardRecord.Format(Merge(user, entries, groups)).Length > OffboardRecord.MaxLength)
        {
            problem ??= NotRecordable;
        }

        return (groups, record, problem);
    }

    private static IEnumerable<string> Merge(AdminUserDetails user, IReadOnlyList<string> recorded, IEnumerable<(Guid Id, string Name, string? Sid)> groups) =>
        recorded.Concat(groups.Select(group => OffboardRecord.Entry(user.Summary.Sid, group.Id, group.Sid))).Distinct(StringComparer.OrdinalIgnoreCase);

    private async Task<string?> ReadRecordAsync(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken) =>
        (await objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(user.Summary.Id), [OffboardRecord.Attribute], 1, cancellationToken))
        ?.Text(OffboardRecord.Attribute);

    // A strict modify of the value that was read, so a record written meanwhile is never overwritten.
    private async Task<bool> WriteRecordAsync(
        AdminSession admin, AdminUserDetails user, string? previous, IEnumerable<string> entries, CancellationToken cancellationToken)
    {
        var list = entries.ToList();
        byte[][] remove = string.IsNullOrEmpty(previous) ? [] : [Encoding.UTF8.GetBytes(previous)];
        byte[][] add = list.Count == 0 ? [] : [Encoding.UTF8.GetBytes(OffboardRecord.Format(list))];
        if (remove.Length == 1 && add.Length == 1 && remove[0].AsSpan().SequenceEqual(add[0]))
        {
            return true;
        }

        return await objects.Directory.ModifyAsync(admin.Account, user.Summary.Id, [new AdminModification(OffboardRecord.Attribute, remove, add)],
            permissive: false, cancellationToken) == AdminChangeOutcome.Done;
    }

    private async Task<IReadOnlyList<AdminOffboardGroup>> RecordedGroupsAsync(
        AdminSession admin, AdminUserDetails user, string? record, CancellationToken cancellationToken)
    {
        var groups = new List<AdminOffboardGroup>();
        foreach (var entry in OffboardRecord.Parse(record) ?? [])
        {
            var group = OffboardRecord.Target(user.Summary.Sid, entry) is { } target
                ? await objects.ReadAsync(admin.Account, target, cancellationToken)
                : null;
            groups.Add(group is null ? new(Guid.Empty, $"A group that can't be read ({entry})") : new(group.Id, group.Details.Summary.Name));
        }

        return groups;
    }

    private async Task RemoveGroupsAsync(
        BrokerRequest request, SessionRequest session, AdminSession admin, AdminUserDetails user, List<AdminOffboardStep> steps, CancellationToken cancellationToken)
    {
        var (groups, record, problem) = await ReadGroupsAsync(admin, user, cancellationToken);
        if (problem is not null)
        {
            steps.Add(new(AdminOffboardSteps.Groups, false, "No groups were removed. " + problem));
            return;
        }

        if (groups.Count == 0)
        {
            steps.Add(new(AdminOffboardSteps.Groups, true, "No groups to remove."));
            return;
        }

        // Recorded first: whatever happens next, what was removed can be added back.
        if (!await WriteRecordAsync(admin, user, record, Merge(user, OffboardRecord.Parse(record)!, groups), cancellationToken))
        {
            steps.Add(new(AdminOffboardSteps.Record, false, "No groups were removed: the list couldn't be recorded on the account."));
            return;
        }

        steps.Add(new(AdminOffboardSteps.Record, true, "Recorded the groups on the account."));
        foreach (var outcome in await ChangeGroupsAsync(request, session, user, groups.Select(group => group.Id), add: false, cancellationToken))
        {
            steps.Add(new(AdminOffboardSteps.Groups, outcome.Done, outcome.Done ? $"Removed from {outcome.Name}." : $"{outcome.Name}: {outcome.ErrorMessage}"));
        }
    }

    private async Task<IReadOnlyList<AdminMembershipOutcome>> ChangeGroupsAsync(
        BrokerRequest request, SessionRequest session, AdminUserDetails user, IEnumerable<Guid> groups, bool add, CancellationToken cancellationToken)
    {
        var outcomes = new List<AdminMembershipOutcome>();
        foreach (var group in groups)
        {
            // One group a time, so one that's refused doesn't stop the others.
            var response = await CallAsync(membership, AdminObjectOperations.ChangeMembership,
                new AdminMembershipChangeRequest(session, [group.ToString("D")], [user.Summary.Id.ToString("D")], add), request, cancellationToken);
            outcomes.Add(response.Success && response.PayloadAs<AdminMembershipChangeResult>()?.Groups is [var outcome]
                ? outcome
                : new AdminMembershipOutcome(group, group.ToString("D"), false, response.ErrorCode, response.ErrorMessage));
        }

        return outcomes;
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
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? offboard.RestoreAsync(request, input, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}
