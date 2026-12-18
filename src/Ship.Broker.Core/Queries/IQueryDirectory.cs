using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// The directory calls only queries and bulk actions need, on top of <see cref="IAdminObjectDirectory"/>. Everything runs as
/// the admin (S4U). Filters come from the broker core (<see cref="BuiltInQueries"/>, <see cref="CustomQueries"/>), never
/// from the portal.
/// </summary>
public interface IQueryDirectory
{
    /// <summary>
    /// Up to <see cref="QuerySearch.MaxEntries"/> entries of the whole domain matching the filter, read a page at a time;
    /// <see cref="AdminEntryPage.More"/> when there were more. DN values come back in extended form, like
    /// <see cref="IAdminObjectDirectory.SearchAsync"/>.
    /// </summary>
    Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, QuerySearch search, CancellationToken cancellationToken);

    /// <summary>
    /// Moves the object to another container, keeping its name: <paramref name="relativeName"/> is its current RDN
    /// (<c>CN=Ann Example</c>) and <paramref name="newParent"/> the container's DN, both as read from the directory.
    /// </summary>
    Task<AdminChangeOutcome> BulkMoveAsync(DirectoryAccount admin, Guid target, string relativeName, string newParent, CancellationToken cancellationToken);
}

/// <summary>A query as the directory runs it, over the whole domain. <see cref="LdapFilter"/> is built and escaped by the broker.</summary>
public sealed record QuerySearch(string LdapFilter, IReadOnlyList<string> Attributes, int MaxEntries);
