using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.People;

/// <summary><see cref="PeopleOperations.Search"/>, run as the signed-in user.</summary>
public sealed partial class PeopleSearchOperation(PeopleGate gate, IPeopleDirectory directory, ILogger<PeopleSearchOperation> logger) : IBrokerOperation
{
    public string Name => PeopleOperations.Search;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PeopleSearchRequest>(request, out var input) ||
            input.Query is { Length: > PeopleSearchRequest.MaxQueryLength } ||
            input.Query?.Any(char.IsControl) == true ||
            input.Page < 0)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (session, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (session is null)
        {
            return refusal!;
        }

        var scope = input.Personal ? session.Scope.WithoutCompanyAttributes() : session.Scope;
        var words = PeopleDirectoryText.Words(input.Query);
        // At least one word has to be long enough, so "a" (or "a b c") can't list the whole directory.
        if (words.Count == 0 || words.Max(word => word.Length) < scope.Policy.MinQueryLength)
        {
            return BrokerResponse.Fail(request.Id, PeopleErrorCodes.QueryTooShort,
                $"Type at least {scope.Policy.MinQueryLength} characters to search.");
        }

        var pageSize = Math.Clamp(input.PageSize, 1, PeopleSearchRequest.MaxPageSize);
        if (scope.SearchAttributes.Count == 0)
        {
            return BrokerResponse.Ok(request.Id, new PeopleSearchResult([], input.Page, pageSize, HasMore: false, Truncated: false));
        }

        var limit = scope.Policy.MaxResults;
        // The directory applies the visibility check and drops repeats while it collects, so hidden or repeated matches
        // don't use up the limit; it stops after one more than the limit, to know whether there are more.
        var hits = await directory.SearchAsync(
            session.Account,
            new PeopleQuery(
                words,
                scope.SearchAttributes,
                PeopleDirectoryText.SearchFilter(scope.VisibilityFilter, words, scope.SearchAttributes),
                scope.SearchBases,
                scope.CardAttributes,
                limit + 1,
                scope.IsVisible),
            cancellationToken);
        var distinct = hits.People.Where(scope.IsVisible).DistinctBy(entry => entry.Id).ToList();
        var visible = PeopleScope.Sorted(distinct).Take(limit).ToList();
        var truncated = distinct.Count > limit || hits.StoppedEarly;
        LogSearched(logger, session.Account.SamAccountName, visible.Count, truncated);

        var skip = (long)input.Page * pageSize;
        var page = skip >= visible.Count ? [] : visible.Skip((int)skip).Take(pageSize).Select(scope.ToCard).ToList();
        return BrokerResponse.Ok(request.Id, new PeopleSearchResult(page, input.Page, pageSize, visible.Count > skip + pageSize, truncated));
    }

    // The search text can be a person's name, so only the number of results is recorded. Debug, because the search box
    // runs a search as people type and would otherwise flood the DC's Application log.
    [LoggerMessage(EventId = 9001, Level = LogLevel.Debug, Message = "{Account} searched for people: {Results} found (more than the limit: {Truncated}).")]
    private static partial void LogSearched(ILogger logger, string account, int results, bool truncated);
}
