using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// <see cref="AdminImportExportOperations.Apply"/>: applies some rows of a previewed plan, as the admin, under the directory
/// write lock. Each row is read and checked again first (<see cref="ImportRows"/>) and applied only when it would still do
/// exactly what the preview showed. The changes themselves go through the console's own operations, so every rule they
/// apply holds here too: a new user is created by the New user wizard's operation (names, template, password rules, the
/// account added disabled and removed again if a step fails), attributes are changed by the All attributes tab's (values to
/// remove must still be there, self-lockout and admin group guards, a recent sign-in where needed), and group members by
/// the Members tab's (protected groups, the admin's routes into the admin group, must-change users). One row failing
/// doesn't stop the rest. A new user gets a generated password (sent back once) unless the plan takes passwords from the
/// file, which must be the ones the preview checked.
/// </summary>
internal sealed partial class ImportApplyOperation(
    ImportExportAccess access, ImportRows rows, ImportPlans plans, IServiceProvider services, IAccountDirectory accounts, PasswordQualityChecker quality,
    ILogger<ImportApplyOperation> logger) : IDirectoryWriteOperation
{
    private const string BrokerErrorMessage = "The directory couldn't make the change. The broker's event log has the details.";
    private const int PasswordAttempts = 3;

    private Dictionary<string, IBrokerOperation>? _operations;

    public string Name => AdminImportExportOperations.Apply;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminImportApplyRequest>(request, out var input) || input.PlanId == Guid.Empty ||
            input.Rows is not { Count: > 0 and <= AdminImportApplyRequest.MaxRows } || input.Rows.Any(row => row is null || row.Line <= 0) ||
            input.Rows.Select(row => row.Line).Distinct().Count() != input.Rows.Count ||
            input.Rows.Any(row => row.Password is not null && !BrokerRequests.IsValidPassword(row.Password)))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // One confirm for the whole action, however many parts it takes.
        Sessions.ConfirmFlow.Join($"plan:{input.PlanId:N}");

        var (admin, policy, refusal) = await access.EnterAsync(request, input.Session, ImportExportAccess.Need.Import, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (plans.Find(input.PlanId, admin!) is not { } plan)
        {
            return access.Refuse(request, admin!, AdminImportExportErrorCodes.PlanExpired, "This preview has expired or was already applied. Preview the import again.",
                $"no open import plan {input.PlanId:D} of this admin");
        }

        switch (plan.TryBeginApply([.. input.Rows.Select(row => row.Line)]))
        {
            case ImportPlan.Start.Closed:
                return access.Refuse(request, admin!, AdminImportExportErrorCodes.PlanExpired, "This preview has expired or was already applied. Preview the import again.",
                    $"import plan {input.PlanId:D} was closed");
            case ImportPlan.Start.Busy:
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "This import is already being applied. Wait for it to finish.");
            case ImportPlan.Start.NotPending:
                return BrokerRequests.InvalidRequest(request);
        }

        try
        {
            var (setup, refused) = await rows.PrepareAsync(admin!, policy!, plan.Options, cancellationToken);
            var outcomes = new List<AdminImportOutcome>();
            PasswordPolicy? passwordPolicy = null;
            foreach (var applied in input.Rows)
            {
                using var item = AuditScope.Item();
                var planned = plan.Pending(applied.Line)!;
                AdminImportOutcome outcome;
                if (refused is { } why)
                {
                    outcome = new AdminImportOutcome(applied.Line, AdminImportOutcomeState.Skipped, planned.Target, null, why.Message, why.Code);
                }
                else if (!plan.SamePassword(planned, applied.Password))
                {
                    outcome = new AdminImportOutcome(applied.Line, AdminImportOutcomeState.Skipped, planned.Target, null,
                        "This row's password isn't the one the preview checked, so it was left alone. Preview the import again.", AdminErrorCodes.ChangedMeanwhile);
                }
                else
                {
                    try
                    {
                        var work = await rows.EvaluateAsync(admin!, setup!, planned.Row with { Password = applied.Password }, request, input.Session, cancellationToken);
                        if (work.Create is not null && !plan.Options.PasswordsFromFile)
                        {
                            passwordPolicy ??= await GeneratorPolicyAsync(cancellationToken);
                        }

                        outcome = await ApplyAsync(request, input.Session, plan, planned, work, applied.Password, passwordPolicy, cancellationToken);
                    }
#pragma warning disable CA1031 // One row failing (reading it again threw) must not lose the rows already done, their new passwords included.
                    catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
                    {
                        LogError(logger, ex, "check the row again", request.Id);
                        outcome = new AdminImportOutcome(applied.Line, AdminImportOutcomeState.Failed, planned.Target, null,
                            "SHIP couldn't read this row's object again to check it, so it was left alone. The broker's event log has the details.", BrokerErrorCodes.BrokerError);
                    }
                }

                Log(admin!, plan, outcome);
                plan.Record(applied.Line, outcome.State);
                outcomes.Add(outcome);
            }

            var remaining = plan.Remaining;
            return BrokerResponse.Ok(request.Id, new AdminImportApplyResult(outcomes, remaining, remaining == 0 ? plans.End(plan, "was applied") : null));
        }
        finally
        {
            plan.EndApply();
        }
    }

    private async Task<AdminImportOutcome> ApplyAsync(
        BrokerRequest request, SessionRequest session, ImportPlan plan, ImportPlannedRow planned, ImportWork work, string? filePassword, PasswordPolicy? passwordPolicy,
        CancellationToken cancellationToken)
    {
        AdminImportOutcome Outcome(AdminImportOutcomeState state, string message, string? code = null, Guid? id = null, string? password = null) =>
            new(work.Line, state, work.Target ?? planned.Target, id ?? work.TargetId, message, code, password);

        switch (work.Action)
        {
            case AdminImportRowAction.Skip:
                return Outcome(AdminImportOutcomeState.Skipped, work.Problem!, work.Code);
            case AdminImportRowAction.NoChange:
                return Outcome(AdminImportOutcomeState.NoChange, "It's already that way.");
        }

        // The admin approved what the preview showed, not what the row would do now.
        if (!string.Equals(work.Fingerprint, planned.Fingerprint, StringComparison.Ordinal))
        {
            return Outcome(AdminImportOutcomeState.Skipped, "It changed since the preview, so it was left alone. Preview the import again to apply it.", AdminErrorCodes.ChangedMeanwhile);
        }

        return work.Create is { } create
            ? await CreateAsync(request, session, plan, work, create, filePassword, passwordPolicy, Outcome, cancellationToken)
            : await UpdateAsync(request, session, work, Outcome, cancellationToken);
    }

    private async Task<AdminImportOutcome> CreateAsync(
        BrokerRequest request, SessionRequest session, ImportPlan plan, ImportWork work, AdminCreateRequest create, string? filePassword, PasswordPolicy? passwordPolicy,
        Func<AdminImportOutcomeState, string, string?, Guid?, string?, AdminImportOutcome> outcome, CancellationToken cancellationToken)
    {
        var user = create.User!;
        BrokerResponse created;
        string password;
        var attempt = 0;
        do
        {
            password = plan.Options.PasswordsFromFile ? filePassword! : PasswordGenerator.Generate(passwordPolicy!, user.SamAccountName, user.DisplayName);
            created = await CallAsync(request, AdminCreateOperations.Create, create with { Session = session, User = user with { Password = password } }, cancellationToken);
        }
        // A generated password SHIP's rules only warn about is replaced by another one; one from the file isn't.
        while (!created.Success && created.ErrorCode == PasswordQualityErrorCodes.Warning && !plan.Options.PasswordsFromFile && ++attempt < PasswordAttempts);

        if (!created.Success || created.PayloadAs<AdminCreateResult>() is not { } result)
        {
            // An error partway (not a refusal) may come after the account was added; say so, so a retry doesn't collide blindly.
            return created.ErrorCode is null or BrokerErrorCodes.BrokerError
                ? outcome(AdminImportOutcomeState.Failed, "SHIP couldn't finish creating this user (the broker's event log has the details). Check whether it exists before importing this row again.",
                    BrokerErrorCodes.BrokerError, null, null)
                : outcome(AdminImportOutcomeState.Failed, created.ErrorMessage ?? BrokerErrorMessage, created.ErrorCode, null, null);
        }

        var generated = plan.Options.PasswordsFromFile ? null : password;
        var id = result.Created.Id;
        var problems = result.Groups.Where(group => !group.Done).Select(group => $"joining {group.Name} failed ({group.ErrorMessage ?? "the directory refused it"})").ToList();

        // The user exists from here on, so this finishes even if the portal gives up.
        if (work.Edits.Count > 0)
        {
            var changed = await CallAsync(request, AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(session, id.ToString("D"), work.Edits), CancellationToken.None);
            if (!changed.Success && changed.ErrorCode != AdminErrorCodes.SavedButUnreadable)
            {
                problems.Add($"{string.Join(", ", work.Edits.Select(edit => edit.Name))} couldn't be set ({changed.ErrorMessage ?? "the directory refused it"})");
            }
        }

        var notes = result.Notes.Count > 0 ? " " + string.Join(" ", result.Notes) : string.Empty;
        return problems.Count == 0
            ? outcome(AdminImportOutcomeState.Done, (generated is null ? "Created with the password from the file." : "Created.") + notes, null, id, generated)
            : outcome(AdminImportOutcomeState.PartlyDone, $"Created, but {string.Join("; ", problems)}.{notes}", AdminErrorCodes.ValueRejected, id, generated);
    }

    private async Task<AdminImportOutcome> UpdateAsync(
        BrokerRequest request, SessionRequest session, ImportWork work, Func<AdminImportOutcomeState, string, string?, Guid?, string?, AdminImportOutcome> outcome,
        CancellationToken cancellationToken)
    {
        var target = work.TargetId!.Value.ToString("D");
        var done = 0;
        if (work.Edits.Count > 0)
        {
            var changed = await CallAsync(request, AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(session, target, work.Edits), cancellationToken);
            if (!changed.Success && changed.ErrorCode != AdminErrorCodes.SavedButUnreadable)
            {
                // Nothing of the row was done, so its groups aren't changed either: the row stays as the preview found it.
                return outcome(AdminImportOutcomeState.Failed, changed.ErrorMessage ?? BrokerErrorMessage, changed.ErrorCode ?? BrokerErrorCodes.BrokerError, null, null);
            }

            done++;
        }

        // Once something was changed, the rest of the row finishes even if the portal gives up.
        var problems = new List<string>();
        foreach (var (group, add) in work.Join.Select(group => (group, true)).Concat(work.Leave.Select(group => (group, false))))
        {
            var changed = await CallAsync(request, AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(session, [group.Id.ToString("D")], [target], add),
                done > 0 ? CancellationToken.None : cancellationToken);
            var result = changed.Success && changed.PayloadAs<AdminMembershipChangeResult>()?.Groups is [var first, ..] ? first : null;
            if (result is { Done: true })
            {
                done++;
                continue;
            }

            if (result is { PartlyDone: true })
            {
                done++;
            }

            problems.Add($"{(add ? "joining" : "leaving")} {group.Name} failed ({result?.ErrorMessage ?? changed.ErrorMessage ?? "the directory refused it"})");
        }

        return problems.Count == 0 ? outcome(AdminImportOutcomeState.Done, "Changed.", null, null, null)
            : done > 0 ? outcome(AdminImportOutcomeState.PartlyDone, $"Partly changed: {string.Join("; ", problems)}.", AdminErrorCodes.ValueRejected, null, null)
            : outcome(AdminImportOutcomeState.Failed, $"Nothing changed: {string.Join("; ", problems)}.", AdminErrorCodes.ValueRejected, null, null);
    }

    /// <summary>
    /// Runs one of the console's own operations for this row, in this request (already under the write lock). One that throws
    /// fails the step, not the import: it's logged with the exception (event 7687).
    /// </summary>
    private async Task<BrokerResponse> CallAsync(BrokerRequest request, string operation, object payload, CancellationToken cancellationToken)
    {
        _operations ??= services.GetServices<IBrokerOperation>().ToDictionary(item => item.Name, StringComparer.Ordinal);
        var inner = request with { Operation = operation, Payload = JsonSerializer.SerializeToElement(payload, payload.GetType(), ChannelProtocol.JsonOptions) };
        try
        {
            return await _operations[operation].HandleAsync(inner, cancellationToken);
        }
#pragma warning disable CA1031 // One row failing (a directory call threw) must not stop the rest; it's reported and logged with the exception.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogError(logger, ex, operation, request.Id);
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, BrokerErrorMessage);
        }
    }

    /// <summary>The domain's rules with SHIP's own, for generated passwords (the domain controller still checks the real ones).</summary>
    private async Task<PasswordPolicy> GeneratorPolicyAsync(CancellationToken cancellationToken)
    {
        var policy = await accounts.GetPasswordPolicyAsync(cancellationToken);
        return quality.Rules is { HasRules: true } rules ? policy with { Quality = rules.Describe() } : policy;
    }

    private void Log(AdminSession admin, ImportPlan plan, AdminImportOutcome outcome)
    {
        var label = outcome.TargetId is { } id ? $"{outcome.Target} ({id:D})" : outcome.Target ?? "a row";
        var state = outcome.State switch
        {
            AdminImportOutcomeState.Done => "done",
            AdminImportOutcomeState.PartlyDone => "partly done",
            AdminImportOutcomeState.NoChange => "already that way",
            AdminImportOutcomeState.Skipped => "skipped",
            _ => "failed",
        };
        if (outcome.State is AdminImportOutcomeState.Done or AdminImportOutcomeState.PartlyDone or AdminImportOutcomeState.NoChange)
        {
            LogApplied(logger, admin.Account.SamAccountName, outcome.Line, label, plan.Id, state);
        }
        else
        {
            LogNotApplied(logger, admin.Account.SamAccountName, outcome.Line, label, plan.Id, state, outcome.Message);
        }
    }

    [LoggerMessage(EventId = 7683, Level = LogLevel.Information, Message = "Admin {Admin}: import row {Line} ({Target}, plan {Plan}): {State}.")]
    private static partial void LogApplied(ILogger logger, string admin, int line, string target, Guid plan, string state);

    [LoggerMessage(EventId = 7684, Level = LogLevel.Warning, Message = "Admin {Admin}: import row {Line} ({Target}, plan {Plan}) {State}: {Reason}")]
    private static partial void LogNotApplied(ILogger logger, string admin, int line, string target, Guid plan, string state, string reason);

    [LoggerMessage(EventId = 7687, Level = LogLevel.Error, Message = "An import step ({Operation}) of request {RequestId} failed with an error.")]
    private static partial void LogError(ILogger logger, Exception exception, string operation, Guid requestId);
}
