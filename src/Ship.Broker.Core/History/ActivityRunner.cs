using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.History;

/// <summary>
/// The shared path of <see cref="AdminHistoryOperations.Activity"/> and <see cref="AdminHistoryOperations.ExportActivity"/>:
/// the admin check, the filters, an object filter read as the admin, the search, and the audit event saying who looked at what
/// (7500) or exported it (7501).
/// </summary>
public sealed class ActivityRunner(HistoryAccess access, ActivityLog activity)
{
    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, bool export, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminActivityRequest>(request, out var input) || input.Session is null ||
            input.Page is < 0 or > ActivityLog.MaxPage || input.PageSize is < 1 or > AdminActivityRequest.MaxPageSize || input.Through is < 1 ||
            (input.Outcome is { } outcome && !Enum.IsDefined(outcome)))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        AdminTarget? target = null;
        if (input.Target is not null && (target = AdminTarget.Parse(input.Target)) is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var action = export ? "exporting SHIP activity" : "looking at SHIP activity";
        var (admin, policy, refusal) = await access.EnterAsync(request, input.Session, HistoryAccess.Need.Activity, action, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        var (filter, problem) = activity.Check(input, policy!);
        if (filter is null)
        {
            return access.Refuse(request, admin!, action, AdminHistoryErrorCodes.InvalidFilter, problem!, "the filters aren't usable: " + problem);
        }

        if (target is not null)
        {
            // Looking at an object's activity isn't something done to it, so the object isn't named as this request's target:
            // otherwise every look would fill its own list.
            AdminObjectState? state;
            using (AuditScope.Item())
            {
                state = await access.Objects.ReadAsync(admin!.Account, target, cancellationToken);
            }

            if (state is null)
            {
                return access.Refuse(request, admin!, action, AdminErrorCodes.NotFound, "That object doesn't exist, or you can't see it.",
                    $"no object {target}, or not visible to the admin");
            }

            filter = filter with { Target = state, Description = $"{filter.Description}, about {state.Label}" };
        }

        ActivityLog.Found? found;
        try
        {
            found = await activity.SearchAsync(filter, policy!.MaxEventsScanned, cancellationToken);
        }
        catch (AuditLogException ex)
        {
            access.LogFailed(admin!, action, ex);
            return BrokerResponse.Fail(request.Id, AdminHistoryErrorCodes.LogUnreadable,
                "The broker couldn't read its event log on the domain controller. The broker's event log has the details.");
        }

        if (found is null)
        {
            return access.Refuse(request, admin!, action, BrokerErrorCodes.Busy, "Others are searching the activity log right now. Try again in a moment.",
                "other searches are reading the event log");
        }

        var matches = found.Matches;
        IReadOnlyList<AdminActivityEvent> shown;
        int page, pageSize;
        bool hasMore;
        if (export)
        {
            shown = [.. matches.Take(AdminActivityRequest.MaxExportRows)];
            (page, pageSize, hasMore) = (0, Math.Max(shown.Count, 1), matches.Count > shown.Count);
        }
        else
        {
            var skip = (long)input.Page * input.PageSize;
            shown = [.. matches.Skip((int)Math.Min(skip, int.MaxValue)).Take(input.PageSize)];
            (page, pageSize, hasMore) = (input.Page, input.PageSize, matches.Count > skip + input.PageSize);
        }

        access.ActivityShown(admin!, filter.Description, shown.Count, export);
        return BrokerResponse.Ok(request.Id, new AdminActivityPage(
            shown,
            page,
            pageSize,
            hasMore,
            found.Truncated,
            found.Truncated ? null : matches.Count,
            filter.From,
            filter.To,
            policy.ActivityDays,
            filter.Target?.Details.Summary,
            found.Through));
    }
}
