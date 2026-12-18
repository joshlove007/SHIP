namespace Ship.Broker.Core.Queries;

/// <summary>
/// Where saved queries are kept: one JSON document for every admin's queries. On a DC it's <c>queries.json</c> in the broker's
/// data folder (SYSTEM and Administrators only); tests and direct LDAP mode keep it in memory. Queries hold no secrets.
/// </summary>
public interface ISavedQueryStore
{
    /// <summary>The document, or null when nothing was saved yet. Throws when it's there but can't be read.</summary>
    Task<string?> ReadAsync(CancellationToken cancellationToken);

    /// <summary>Replaces the document in one step.</summary>
    Task WriteAsync(string text, CancellationToken cancellationToken);
}
