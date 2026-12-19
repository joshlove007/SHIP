using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// <see cref="AdminHygieneOperations.Runs"/> and <see cref="AdminHygieneOperations.Run"/>: the reports scheduled runs wrote.
/// A run reads with the broker's rights, so a report is shown with only the accounts the admin can read now (looked up as the
/// admin, by objectGUID); the rest are counted, never named. The list only gives counts.
/// </summary>
public sealed partial class CleanupReportOperations(
    AdminGate gate, AdminObjects objects, CleanupRuns runs, StaleActions actions, IOptionsMonitor<CleanupPolicy> policy, ILogger<CleanupReportOperations> logger)
{
    private const int LookupChunk = 100;

    public async Task<BrokerResponse> ListAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var session))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var current = policy.CurrentOrNull();
        return Read(request, admin) is { } reports
            ? BrokerResponse.Ok(request.Id, new AdminCleanupRunList([.. reports.Select(report => report.Summary)], current?.ScheduleEnabled == true,
                current?.ScheduledAction ?? AdminCleanupMode.ReportOnly))
            : Unavailable(request);
    }

    public async Task<BrokerResponse> GetAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminCleanupRunRequest>(request, out var input) || input.Id == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (Read(request, admin) is not { } reports)
        {
            return Unavailable(request);
        }

        if (reports.FirstOrDefault(report => report.Summary.Id == input.Id) is not { } found)
        {
            LogRefused(logger, admin.Account.SamAccountName, $"no report {input.Id:D}");
            return BrokerResponse.Fail(request.Id, AdminHygieneErrorCodes.RunNotFound, "That report doesn't exist anymore. SHIP keeps the latest ones only.");
        }

        var visible = new Dictionary<Guid, AdminObjectSummary>();
        foreach (var chunk in found.Entries.Select(entry => entry.Id).Distinct().Chunk(LookupChunk))
        {
            foreach (var (id, summary) in await objects.ResolveAsync(admin.Account, chunk, cancellationToken))
            {
                visible[id] = summary;
            }
        }

        // The run read names and sign-in dates with the broker's rights; an admin the policy hides them from doesn't get them
        // here either: each account is named as the admin's own lookup names it (no displayName when that's hidden).
        var hidden = objects.Rules.NeverRead;
        var datesHidden = hidden.Contains("lastLogon") || hidden.Contains("lastLogonTimestamp");
        var shown = found.Entries
            .Where(entry => visible.ContainsKey(entry.Id))
            .Select(entry => entry with { Name = visible[entry.Id].Name, LastSignIn = datesHidden ? null : entry.LastSignIn })
            .ToList();
        LogOpened(logger, admin.Account.SamAccountName, found.Summary.Id, shown.Count, found.Entries.Count - shown.Count);
        return BrokerResponse.Ok(request.Id, new AdminCleanupRun(found.Summary, found.Rules, shown, found.Entries.Count - shown.Count, await actions.ForAsync(admin, cancellationToken)));
    }

    private async Task<(AdminSession? Admin, BrokerResponse? Refusal)> EnterAsync(BrokerRequest request, SessionRequest? session, CancellationToken cancellationToken)
    {
        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, refusal);
        }

        return objects.Unavailable(request, admin) is { } unavailable ? (null, unavailable) : (admin, null);
    }

    private IReadOnlyList<CleanupReport>? Read(BrokerRequest request, AdminSession admin)
    {
        try
        {
            return runs.Reports();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            LogUnreadable(logger, ex, admin.Account.SamAccountName, request.Operation);
            return null;
        }
    }

    private static BrokerResponse Unavailable(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, AdminHygieneErrorCodes.StoreUnavailable, "The reports of scheduled runs can't be read on the domain controller right now. The broker's event log has the details.");

    [LoggerMessage(EventId = 7656, Level = LogLevel.Information, Message = "Admin {Admin} opened stale account cleanup report {Report}: {Shown} accounts shown, {Hidden} they can't see left out.")]
    private static partial void LogOpened(ILogger logger, string admin, Guid report, int shown, int hidden);

    [LoggerMessage(EventId = 7641, Level = LogLevel.Warning, Message = "Stale accounts refused for {Admin}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string reason);

    [LoggerMessage(EventId = 7652, Level = LogLevel.Error, Message = "The stale account cleanup state can't be read for {Admin} ({Operation}).")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string admin, string operation);
}
