using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.RecycleBin;

/// <summary>
/// <see cref="RecycleBinOperations.Search"/>: deleted objects in the domain's Deleted Objects container, newest deletions
/// first, as the admin. At most <see cref="RecycleBinPolicy.MaxScanned"/> are looked at; pages are counted after objects
/// SHIP doesn't list are dropped, and only the parents of the objects on the page are looked up.
/// </summary>
public sealed class DeletedObjectSearchOperation(RecycleBinActions actions) : IBrokerOperation
{
    private const string Action = "listing deleted objects";

    public string Name => RecycleBinOperations.Search;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminDeletedSearchRequest>(request, out var input) || !Enum.IsDefined(input.Filter) ||
            !AdminObjectText.IsValidQuery(input.Query, AdminDeletedSearchRequest.MaxQueryLength) || input.Page < 0)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var pageSize = Math.Clamp(input.PageSize, 1, AdminDeletedSearchRequest.MaxPageSize);
        var (admin, refusal) = await actions.EnterRecycleBinAsync(request, input.Session, Action, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var maxScanned = actions.Policy.MaxScanned;
        if (((long)input.Page + 1) * pageSize > maxScanned)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var filter = RecycleBinText.Filter(input.Filter, input.Query, actions.Objects.Rules.NeverRead);
        var found = await actions.Directory.SearchDeletedAsync(admin.Account, filter, actions.Attributes, maxScanned, cancellationToken);
        if (found is null)
        {
            return actions.Refuse(request, admin, Action, "Deleted Objects", RecycleBinErrorCodes.DeletedObjectsHidden,
                "You can't see the Deleted Objects container. By default only Domain Admins can; Active Directory's permissions decide.",
                "the admin can't list Deleted Objects");
        }

        var domain = await actions.DomainDnAsync(admin, cancellationToken);
        var items = found.Entries.Select(entry => RecycleBinActions.ToDeleted(entry, domain)).OfType<DeletedObject>()
            .Select(deleted => deleted.Item)
            .DistinctBy(item => item.Id)
            .OrderByDescending(item => item.DeletedAt ?? DateTimeOffset.MinValue)
            .ThenBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        var skip = input.Page * pageSize;
        var page = await actions.WithParentsAsync(admin, [.. items.Skip(skip).Take(pageSize)], cancellationToken);
        return BrokerResponse.Ok(request.Id, new AdminDeletedObjectList(page, input.Page, pageSize, items.Count > skip + pageSize, found.More, found.More ? null : items.Count));
    }
}
