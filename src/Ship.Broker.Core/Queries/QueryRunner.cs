using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// Runs queries as the admin: turns a request into a filter the broker built (a built-in query, a saved query or a
/// definition from the builder), searches the domain with it up to <see cref="QueriesPolicy.MaxResults"/> objects, narrows
/// the results where LDAP can't, and pages them. Attributes the policy hides are never read.
/// </summary>
internal sealed partial class QueryRunner(
    QueryAccess access, IQueryDirectory directory, AdminObjects objects, SavedQueries saved, CustomQueries custom, QueryExports exports,
    TimeProvider timeProvider, ILogger<QueryRunner> logger)
{
    public const string CustomTitle = "Custom query";

    /// <summary>Handles <see cref="AdminQueryOperations.Run"/> and, with <paramref name="export"/>, <see cref="AdminQueryOperations.Export"/>.</summary>
    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, bool export, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!BrokerRequests.TryRead<AdminQueryRunRequest>(request, out var input) || !IsValid(input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var all = export || input.All;
        var pageSize = Math.Clamp(input.PageSize, 1, AdminQueryRunRequest.MaxPageSize);
        var (admin, policy, refusal) = await access.EnterAsync(request, input.Session, QueryAccess.Need.Queries, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        // A page starting past the most a query looks at can't have results (and keeps page * size far from overflowing).
        if (!all && (long)input.Page * pageSize >= policy!.MaxResults)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        CompiledQuery? query;
        string name;
        (string Code, string Message, string Reason)? problem;
        try
        {
            (query, name, problem) = await CompileAsync(admin!, input, cancellationToken);
        }
        catch (SavedQueryStoreException ex)
        {
            return access.StoreFailed(request, admin!, ex);
        }

        if (problem is { } refused)
        {
            return access.RefuseQuery(request, admin!, refused.Code, refused.Message, refused.Reason);
        }

        var result = await RunAsync(admin!.Account, query!, policy!.MaxResults, all ? 0 : input.Page, pageSize, all, cancellationToken);
        if (export)
        {
            LogExported(logger, admin.Account.SamAccountName, name, result.Total);
            return BrokerResponse.Ok(request.Id, exports.Start(admin.Account.Sid, result));
        }

        if (input.Page == 0 || all)
        {
            LogRan(logger, admin.Account.SamAccountName, name, result.Total, result.Truncated ? " (stopped at the most objects a query looks at)" : string.Empty);
        }

        if (all)
        {
            // For selecting them all: only the objects, and no more than a bulk action changes, so the answer stays small.
            result = result with { Rows = [.. result.Rows.Take(policy.MaxBulkObjects).Select(row => row with { Cells = [] })] };
        }

        return BrokerResponse.Ok(request.Id, result);
    }

    /// <summary>The query a request names, how the audit log names it, or why it can't run.</summary>
    public async Task<(CompiledQuery? Query, string Name, (string Code, string Message, string Reason)? Problem)> CompileAsync(
        AdminSession admin, AdminQueryRunRequest input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(input);
        var now = timeProvider.GetUtcNow();
        if (input.Query is { } id)
        {
            if (BuiltInQueries.Find(id) is { } builtIn)
            {
                if (builtIn.HiddenAttribute(objects.Rules.NeverRead) is { } hidden)
                {
                    return (null, id, (AdminQueryErrorCodes.InvalidQuery, $"This query needs {hidden}, which the broker policy hides.", $"{id} needs the hidden attribute {hidden}"));
                }

                var (values, invalid) = builtIn.Resolve(input.Parameters);
                if (invalid is not null)
                {
                    return (null, id, (AdminQueryErrorCodes.InvalidQuery, invalid, $"{id}: a parameter doesn't fit"));
                }

                var maxAge = builtIn.NeedsPasswordAge ? await MaxPasswordAgeAsync(admin.Account, cancellationToken) : null;
                return (builtIn.Compile(new QueryContext(now, values!, maxAge)), id, null);
            }

            if (Guid.TryParseExact(id, "D", out var savedId) && input.Parameters is not { Count: > 0 } &&
                await saved.FindAsync(admin.Account, savedId, cancellationToken) is { } record)
            {
                var (compiled, problem) = await custom.CompileAsync(admin.Account, record.Name, record.Definition, now, cancellationToken);
                var label = $"\"{record.Name}\" ({record.Id:D})";
                return problem is null ? (compiled, label, null) : (null, label, (AdminQueryErrorCodes.InvalidQuery, problem, $"saved query {label}: {problem}"));
            }

            return (null, id, (AdminQueryErrorCodes.UnknownQuery, "That query doesn't exist, or it's another admin's personal query.", $"no query {id} visible to the admin"));
        }

        var (query, customProblem) = await custom.CompileAsync(admin.Account, CustomTitle, input.Custom, now, cancellationToken);
        return customProblem is null
            ? (query, "a custom query", null)
            : (null, "a custom query", (AdminQueryErrorCodes.InvalidQuery, customProblem, "a custom query: " + customProblem));
    }

    /// <summary>
    /// Searches the domain as the admin, keeps what <see cref="CompiledQuery.Keep"/> keeps, drops duplicates and objects
    /// without a readable objectGUID, and sorts by name. Counting happens after that, so <see cref="AdminQueryResult.Total"/>
    /// is what the admin sees.
    /// </summary>
    public async Task<AdminQueryResult> RunAsync(DirectoryAccount admin, CompiledQuery query, int maxResults, int page, int pageSize, bool all, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        var attributes = objects.Rules.Without(AdminObjects.SummaryAttributes.Concat(query.AllAttributes).Distinct(StringComparer.OrdinalIgnoreCase));
        var found = await directory.SearchAsync(admin, new QuerySearch(query.LdapFilter, attributes, maxResults), cancellationToken);
        var matched = found.Entries
            .Where(entry => query.Keep?.Invoke(entry) != false)
            .Select(entry => (Entry: entry, Summary: AdminObjects.ToSummary(entry)))
            .ToList();
        // Matches without a readable objectGUID can't be shown or acted on; they're counted, so results say they're incomplete.
        var unreadable = matched.Count(pair => pair.Summary is null);
        var rows = matched
            .Where(pair => pair.Summary is not null)
            .DistinctBy(pair => pair.Summary!.Id)
            .OrderBy(pair => pair.Summary!.Name, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(pair => pair.Summary!.DistinguishedName, StringComparer.OrdinalIgnoreCase)
            .Select(pair => new AdminQueryRow(pair.Summary!, [.. query.Columns.Select(column => column.Value(pair.Entry))]))
            .ToList();
        var columns = query.Columns.Select(column => column.Column).ToList();
        if (all)
        {
            return new AdminQueryResult(query.Title, columns, rows, 0, rows.Count, rows.Count, found.More, unreadable);
        }

        return new AdminQueryResult(query.Title, columns, [.. rows.Skip((int)Math.Min((long)page * pageSize, int.MaxValue)).Take(pageSize)], page, pageSize, rows.Count, found.More, unreadable);
    }

    private static bool IsValid(AdminQueryRunRequest input) =>
        input.Page >= 0 &&
        (input.Query is null) != (input.Custom is null) &&
        (input.Query is null || (input.Query.Length is > 0 and <= 64 && input.Query.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))) &&
        (input.Parameters is null || (input.Parameters.Count <= AdminQueryRunRequest.MaxParameters &&
            input.Parameters.All(pair => pair.Key is { Length: > 0 and <= 32 } && pair.Value is { Length: <= AdminQueryRunRequest.MaxParameterLength })));

    // maxPwdAge is a negative interval in 100 ns units; 0 (or the smallest value) means passwords never expire.
    private async Task<TimeSpan?> MaxPasswordAgeAsync(DirectoryAccount admin, CancellationToken cancellationToken) =>
        await objects.Directory.ReadAsync(admin, null, objects.Rules.Without(["objectGUID", "maxPwdAge"]), 1, cancellationToken) is { } domain &&
        domain.Number("maxPwdAge") is { } ticks and < 0 and > long.MinValue
            ? TimeSpan.FromTicks(-ticks)
            : null;

    [LoggerMessage(EventId = 7350, Level = LogLevel.Information, Message = "Admin {Admin} ran query {Query}: {Count} found{Truncated}.")]
    private static partial void LogRan(ILogger logger, string admin, string query, int count, string truncated);

    [LoggerMessage(EventId = 7351, Level = LogLevel.Information, Message = "Admin {Admin} exported query {Query} as CSV: {Count} rows.")]
    private static partial void LogExported(ILogger logger, string admin, string query, int count);
}
