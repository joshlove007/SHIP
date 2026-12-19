using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.Search"/>, run as the helpdesk user in the helpdesk's OUs only. Protected, built-in and
/// critical accounts and the helpdesk user's own are left out before the limit counts, so they never use it up.
/// </summary>
public sealed class HelpdeskSearchOperation(HelpdeskGate gate, IHelpdeskDirectory directory) : IBrokerOperation
{
    /// <summary>The most users a search shows; broader searches have to be narrowed down.</summary>
    public const int MaxResults = 50;

    public string Name => HelpdeskOperations.Search;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskSearchRequest>(request, out var input) ||
            input.Query is { Length: > HelpdeskSearchRequest.MaxQueryLength } ||
            input.Query?.Any(char.IsControl) == true)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (helpdesk, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (helpdesk is null)
        {
            return refusal!;
        }

        var scope = gate.Policy.Scope;
        var text = input.Query?.Trim() ?? string.Empty;
        bool Shown(HelpdeskFoundUser user) => HelpdeskTargets.InScope(user.DistinguishedName, scope) && HelpdeskTargets.MayList(user.Summary, helpdesk.Account);
        var seen = new HashSet<Guid>();
        // Hidden email addresses aren't searched either, or a search by address would say whose it is.
        var hits = await directory.SearchUsersAsync(
            helpdesk.Account,
            new HelpdeskSearch(text, AdminDirectoryText.UserSearchFilter(text, HelpdeskCards.ShowsMail(gate.Policy)), scope, MaxResults + 1, user => Shown(user) && seen.Add(user.Summary.Id)),
            cancellationToken);
        var users = hits.Users
            .Where(Shown)
            .DistinctBy(user => user.Summary.Id)
            .Select(user => HelpdeskCards.Summarize(user.Summary, gate.Policy))
            .OrderBy(user => user.DisplayName, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(user => user.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return BrokerResponse.Ok(request.Id, new HelpdeskSearchResult([.. users.Take(MaxResults)], users.Count > MaxResults || hits.StoppedEarly));
    }
}
