namespace Ship.Broker.Core.People;

/// <summary>
/// The directory side of people search. Every call runs as <c>user</c>, the signed-in user (S4U on a DC), so Active
/// Directory's own read permissions decide what they see. Nothing here runs with the broker's own rights.
/// </summary>
public interface IPeopleDirectory
{
    /// <summary>The distinguished name of a group (sAMAccountName or DN), or null when <paramref name="user"/> can't find it.</summary>
    Task<string?> FindGroupAsync(DirectoryAccount user, string group, CancellationToken cancellationToken);

    /// <summary>Everyone matching the query, up to its size limit, in no particular order.</summary>
    Task<IReadOnlyList<PersonEntry>> SearchAsync(DirectoryAccount user, PeopleQuery query, CancellationToken cancellationToken);

    /// <summary>The person, or null when there's no such person, they don't match the filter, or the user can't read them.</summary>
    Task<PersonRecord?> GetAsync(DirectoryAccount user, PersonLookup lookup, CancellationToken cancellationToken);

    /// <summary>The person's photos, or null when there's no such person (as for <see cref="GetAsync"/>).</summary>
    Task<PersonPhotoData?> GetPhotoAsync(DirectoryAccount user, PersonLookup lookup, CancellationToken cancellationToken);
}
