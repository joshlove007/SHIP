using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Queries;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// <see cref="AdminHygieneOperations.Stale"/>: the stale accounts page. Everything is searched as the admin (S4U), so an
/// admin only sees accounts they can read; the cleanup policy's exclusions always apply, and a group it names that the admin
/// can't find refuses the list rather than showing its members. Exact sign-ins come from every DC where that's cheap
/// (<see cref="ExactSignIns"/>). Acting on the list is a bulk action, with every rule bulk actions have.
/// A Cleanup section the broker can't use refuses the page (event 2006) on purpose: the exclusions depend on it.
/// </summary>
public sealed partial class StaleListOperation(
    AdminGate gate,
    AdminObjects objects,
    IQueryDirectory queries,
    StaleActions actions,
    ExactSignIns exact,
    IOptionsMonitor<CleanupPolicy> policy,
    TimeProvider timeProvider,
    ILogger<StaleListOperation> logger) : IBrokerOperation
{
    /// <summary>The most reads of other DCs one list makes to get exact sign-ins.</summary>
    public const int ExactBudget = 600;

    public string Name => AdminHygieneOperations.Stale;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminStaleRequest>(request, out var input) ||
            input.InactiveDays is < AdminStaleRequest.MinInactiveDays or > AdminStaleRequest.MaxDays ||
            input.NeverSignedInDays is < AdminStaleRequest.MinNeverSignedInDays or > AdminStaleRequest.MaxDays ||
            (!input.IncludeUsers && !input.IncludeComputers))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        var current = policy.CurrentValue;
        if (StaleRules.Needed.FirstOrDefault(objects.Rules.NeverRead.Contains) is { } hidden)
        {
            return Refuse(request, admin, AdminHygieneErrorCodes.RulesUnavailable,
                $"Stale accounts need {hidden}, which the broker policy hides.", $"{hidden} is hidden by the Admin policy");
        }

        var attributes = objects.Rules.Without(StaleRules.Attributes);
        Task<AdminEntryPage> Search(string filter, int max) => queries.SearchAsync(admin.Account, new QuerySearch(filter, attributes, max), cancellationToken);
        var (groups, missing) = await StaleScanner.ResolveGroupsAsync(current.ExcludedGroups, filter => Search(filter, 2));
        if (groups is null)
        {
            return Refuse(request, admin, AdminHygieneErrorCodes.ExclusionUnknown,
                $"The cleanup settings never touch members of {missing}, but you can't see that group (or there's no such group), so nothing is listed. Check Settings, Stale account cleanup.",
                $"the excluded group '{missing}' wasn't found as the admin");
        }

        var rules = new StaleRules(
            timeProvider.GetUtcNow(),
            input.InactiveDays ?? current.InactiveDays,
            input.NeverSignedInDays ?? current.NeverSignedInDays,
            input.IncludeExpired ?? current.IncludeExpired,
            input.IncludeDisabled,
            input.IncludeUsers,
            input.IncludeComputers,
            current.ExcludedOus,
            groups);
        var scan = await StaleScanner.ScanAsync(rules, filter => Search(filter, current.MaxScanned), exact,
            attributes.Contains("lastLogon", StringComparer.OrdinalIgnoreCase), ExactBudget, null, cancellationToken);
        var described = rules.Describe();
        LogListed(logger, admin.Account.SamAccountName, described, scan.Stale.Count, scan.Excluded, scan.SignedInSince);
        return BrokerResponse.Ok(request.Id, new AdminStaleResult(
            [.. scan.Stale.Select(candidate => candidate.ToAccount())],
            rules.InactiveDays,
            rules.NeverSignedInDays,
            rules.IncludeExpired,
            scan.Excluded,
            scan.SignedInSince,
            scan.Truncated,
            scan.Unreadable,
            scan.ExactNote,
            await actions.ForAsync(admin, cancellationToken)));
    }

    private BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string code, string message, string reason)
    {
        LogRefused(logger, admin.Account.SamAccountName, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    [LoggerMessage(EventId = 7640, Level = LogLevel.Information, Message = "Admin {Admin} listed stale accounts ({Rules}): {Count} found, {Excluded} excluded, {SignedIn} signed in since on another domain controller.")]
    private static partial void LogListed(ILogger logger, string admin, string rules, int count, int excluded, int signedIn);

    [LoggerMessage(EventId = 7641, Level = LogLevel.Warning, Message = "Stale accounts refused for {Admin}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string reason);

}
