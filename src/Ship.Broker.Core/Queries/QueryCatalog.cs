using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// What the Queries page lists for an admin: the built-in pack (with the ones the policy keeps from running marked), the
/// saved queries they can see, the builder's attributes and what bulk actions may do.
/// </summary>
internal sealed class QueryCatalog(QueryAccess access, AdminObjects objects, SavedQueries saved, CustomQueries custom, BulkActions bulk)
{
    public async Task<AdminQueryCatalog> BuildAsync(BrokerRequest request, AdminSession admin, QueriesPolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(policy);
        var neverRead = objects.Rules.NeverRead;
        IReadOnlyList<AdminSavedQuery> visible = [];
        string? savedError = null;
        try
        {
            // Without their definitions: 250 of the largest ones a builder makes wouldn't fit in one channel message.
            visible = [.. (await saved.VisibleAsync(admin.Account, cancellationToken)).Select(query => SavedQueries.ToContract(query, admin.Account) with { Definition = null })];
        }
        catch (SavedQueryStoreException ex)
        {
            // The rest of the page still works; saving stays refused until the file can be read.
            savedError = access.StoreFailed(request, admin, ex).ErrorMessage;
        }

        var readOnly = access.Gate.Policy.ReadOnly;
        var attributes = policy.BulkAttributeNames.Where(name => QueriesPolicy.MayBulkSet(name) && !neverRead.Contains(name) && !readOnly.Contains(name)).ToList();
        return new AdminQueryCatalog(
            [.. BuiltInQueries.All.Select(query => query.Describe(neverRead))],
            visible,
            custom.Offered(),
            new AdminBulkOptions(policy.AllowBulkActions, policy.MaxBulkObjects, access.Gate.Policy.AllowAttributeEditing ? attributes : [], bulk.LapsAvailable),
            policy.MaxResults,
            savedError);
    }
}
