using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.People;

/// <summary><see cref="PeopleOperations.Photo"/>: a person's photo, read as the signed-in user, when the policy shows photos.</summary>
public sealed class PeoplePhotoOperation(PeopleGate gate, IPeopleDirectory directory) : IBrokerOperation
{
    public string Name => PeopleOperations.Photo;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PersonPhotoRequest>(request, out var input) || input.Id == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (session, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (session is null)
        {
            return refusal!;
        }

        var scope = session.Scope;
        if (!scope.Policy.ShowPhotos)
        {
            return PeopleOperationText.NotFound(request);
        }

        var found = await directory.GetPhotoAsync(
            session.Account, new PersonLookup(input.Id, scope.VisibilityFilter, scope.SearchBases, [], WithOrgChart: false), cancellationToken);
        if (found is null || found.Person.Id != input.Id || !scope.IsVisible(found.Person))
        {
            return PeopleOperationText.NotFound(request);
        }

        var bytes = input.Large ? found.Photo ?? found.Thumbnail : found.Thumbnail ?? found.Photo;
        return bytes is not null && PhotoData.ToDataUrl(bytes) is { } dataUrl
            ? BrokerResponse.Ok(request.Id, new PersonPhoto(dataUrl))
            : PeopleOperationText.NotFound(request);
    }
}
