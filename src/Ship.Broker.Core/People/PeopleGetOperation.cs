using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.People;

/// <summary><see cref="PeopleOperations.Get"/>: a person's card and org chart, read as the signed-in user.</summary>
public sealed partial class PeopleGetOperation(PeopleGate gate, IPeopleDirectory directory, ILogger<PeopleGetOperation> logger) : IBrokerOperation
{
    public string Name => PeopleOperations.Get;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PersonRequest>(request, out var input) || input.Id == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (session, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (session is null)
        {
            return refusal!;
        }

        var scope = input.Personal ? session.Scope.WithoutCompanyAttributes() : session.Scope;
        var orgChart = scope.Policy.ShowOrgChart;
        var found = await directory.GetAsync(
            session.Account,
            new PersonLookup(input.Id, scope.VisibilityFilter, scope.SearchBases, scope.DetailAttributes, orgChart, scope.IsVisible),
            cancellationToken);
        if (found is not { } record || record.Person.Id != input.Id || !scope.IsVisible(record.Person))
        {
            return PeopleOperationText.NotFound(request);
        }

        LogViewed(logger, session.Account.SamAccountName, input.Id);
        var person = record.Person;
        return BrokerResponse.Ok(request.Id, new PersonDetails(
            scope.ToCard(person),
            PeopleScope.Fields(person, scope.DetailFields),
            orgChart ? Managers(scope, record) : [],
            orgChart
                ? [.. PeopleScope.Sorted(record.DirectReports.Where(entry => entry.Id != person.Id && scope.IsVisible(entry)).DistinctBy(entry => entry.Id))
                    .Take(PersonLookup.MaxDirectReports)
                    .Select(scope.ToCard)]
                : []));
    }

    // The chain ends at the first manager the user may not see, so nobody hidden is skipped over.
    private static List<PersonCard> Managers(PeopleScope scope, PersonRecord record)
    {
        var seen = new HashSet<Guid> { record.Person.Id };
        return [.. record.Managers
            .Take(PersonLookup.MaxManagers)
            .TakeWhile(entry => scope.IsVisible(entry) && seen.Add(entry.Id))
            .Select(scope.ToCard)];
    }

    [LoggerMessage(EventId = 9002, Level = LogLevel.Information, Message = "{Account} opened the card of person {Person}.")]
    private static partial void LogViewed(ILogger logger, string account, Guid person);
}
