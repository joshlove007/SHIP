using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// <see cref="AdminQueryOperations.BulkPreview"/>: the dry run every bulk action starts with. Each object is read as the admin
/// and checked; nothing changes. When anything would change, the plan is kept for this admin to apply.
/// </summary>
internal sealed partial class BulkPreviewOperation(QueryAccess access, BulkActions actions, BulkPlans plans, ILogger<BulkPreviewOperation> logger) : IBrokerOperation
{
    public string Name => AdminQueryOperations.BulkPreview;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminBulkPreviewRequest>(request, out var input) || Parse(input) is not { } bulk ||
            input.Targets is not { Count: > 0 and <= AdminBulkPreviewRequest.MaxTargets } || Targets(input.Targets) is not { } targets)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, policy, refusal) = await access.EnterAsync(request, input.Session, QueryAccess.Need.Bulk, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        // Counted once duplicates are gone, so the same object twice doesn't use up the limit.
        if (targets.Count > policy!.MaxBulkObjects)
        {
            return access.RefuseBulk(request, admin!, AdminQueryErrorCodes.TooManyObjects, $"Choose at most {policy.MaxBulkObjects} objects for one bulk action.",
                $"{targets.Count} objects, more than the {policy.MaxBulkObjects} allowed");
        }

        var (target, refused) = await actions.PrepareAsync(admin!, bulk, policy, cancellationToken);
        if (refused is { } why)
        {
            return access.RefuseBulk(request, admin!, why.Code, why.Message, why.Reason);
        }

        var evaluations = new List<BulkEvaluation>();
        foreach (var id in targets)
        {
            using (AuditScope.Item())
            {
                // Named before it's read, so a read that fails still names the object it was for (event 2006).
                AuditScope.AddTarget(id, null);
                evaluations.Add(await actions.EvaluateAsync(admin!, target!, id, cancellationToken));
            }
        }

        // As a single change would: the whole preview asks for the sign-in, so the page can offer it.
        if (evaluations.Any(evaluation => evaluation.Code == AdminErrorCodes.ReauthenticationRequired))
        {
            return access.RefuseBulk(request, admin!, AdminErrorCodes.ReauthenticationRequired,
                "Some of these are protected, your own account or app accounts, so this needs a recent sign-in. Sign in again to continue.",
                "the selection holds protected objects or the admin's own account, and the sign-in isn't recent");
        }

        var items = evaluations.Select(evaluation => evaluation.ToItem()).ToList();
        var changes = items.Where(item => item.State == AdminBulkItemState.Change).ToDictionary(item => item.Id, item => item.Name);
        var expected = evaluations.Where(evaluation => evaluation.State == AdminBulkItemState.Change && evaluation.Before is not null)
            .ToDictionary(evaluation => evaluation.Id, evaluation => evaluation.Before!);
        // Counted once each object was read and checked, so only what would really change counts.
        if (actions.MaxChanges(bulk.Action) is { } max && changes.Count > max)
        {
            return access.RefuseBulk(request, admin!, AdminQueryErrorCodes.TooManyObjects, $"Move at most {max} objects at once.",
                $"{changes.Count} objects to move, more than AdminLifecycle:MaxBulkMove ({max})");
        }

        var noChange = items.Count(item => item.State == AdminBulkItemState.NoChange);
        var skipped = items.Count(item => item.State == AdminBulkItemState.Skip);
        BulkPlan? plan = null;
        if (changes.Count > 0 && (plan = plans.Start(admin!, bulk, target!.Description, changes, noChange, skipped, expected)) is null)
        {
            return access.RefuseBulk(request, admin!, AdminQueryErrorCodes.TooManyPlans,
                "Too many bulk actions are waiting to be applied on the domain controller. Try again in a few minutes.", "the broker holds the most plans it keeps");
        }

        LogPreviewed(logger, admin!.Account.SamAccountName, target!.Description, plan?.Id, changes.Count, noChange, skipped);
        return BrokerResponse.Ok(request.Id, new AdminBulkPlan(plan?.Id, bulk.Action, target.Description, items, plan?.Expires));
    }

    /// <summary>The objectGUIDs, without duplicates; null when one isn't an objectGUID.</summary>
    private static List<Guid>? Targets(IReadOnlyList<string> values)
    {
        var ids = new List<Guid>();
        foreach (var value in values)
        {
            if (AdminTarget.Parse(value) is not { ObjectGuid: { } id })
            {
                return null;
            }

            if (!ids.Contains(id))
            {
                ids.Add(id);
            }
        }

        return ids;
    }

    /// <summary>The action with exactly what it needs: a group, a container, an attribute and value, or a note; null for anything else.</summary>
    private static BulkRequest? Parse(AdminBulkPreviewRequest input)
    {
        if (!Enum.IsDefined(input.Action))
        {
            return null;
        }

        var group = AdminTarget.Parse(input.Group)?.ObjectGuid;
        var container = AdminTarget.Parse(input.Container)?.ObjectGuid;
        var membership = input.Action is AdminBulkAction.AddToGroup or AdminBulkAction.RemoveFromGroup;
        var move = input.Action == AdminBulkAction.Move;
        var set = input.Action == AdminBulkAction.SetAttribute;
        var note = input.Action == AdminBulkAction.AddNote;
        if (membership != (input.Group is not null) || (membership && group is null) ||
            move != (input.Container is not null) || (move && container is null) ||
            set != (input.Attribute is not null) || (!set && !note && input.Value is not null) || (note && input.Value is null))
        {
            return null;
        }

        if (note)
        {
            var text = input.Value!.Trim();
            return text.Length is > 0 and <= AdminBulkPreviewRequest.MaxNoteLength && !text.Any(char.IsControl)
                ? new BulkRequest(input.Action, Value: text)
                : null;
        }

        if (!set)
        {
            return new BulkRequest(input.Action, group, container);
        }

        var value = input.Value?.Trim() ?? string.Empty;
        return AttributeName().IsMatch(input.Attribute!) && value.Length <= AdminBulkPreviewRequest.MaxValueLength && !value.Any(char.IsControl)
            ? new BulkRequest(input.Action, Attribute: input.Attribute, Value: value)
            : null;
    }

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();

    [LoggerMessage(EventId = 7360, Level = LogLevel.Information,
        Message = "Admin {Admin} previewed bulk action \"{Action}\" (plan {Plan}): {Change} to change, {NoChange} already that way, {Skipped} skipped.")]
    private static partial void LogPreviewed(ILogger logger, string admin, string action, Guid? plan, int change, int noChange, int skipped);
}
