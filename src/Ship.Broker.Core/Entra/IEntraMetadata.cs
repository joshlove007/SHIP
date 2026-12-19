namespace Ship.Broker.Core.Entra;

/// <summary>Where the broker gets a tenant's signing keys. On a DC, <see cref="EntraMetadata"/> fetches them from Microsoft over HTTPS.</summary>
public interface IEntraMetadata
{
    /// <summary>
    /// The tenant's issuer and the keys that tokens for the app <paramref name="clientId"/> are signed with (the app's own
    /// key when it has one), or null when they can't be fetched. <paramref name="refresh"/> asks for a
    /// fresh copy because a token named a key that isn't in the cached one (Microsoft rotates keys); implementations may
    /// still answer from the cache when they fetched very recently, so a stream of made-up key ids can't flood Microsoft.
    /// </summary>
    Task<EntraTenantKeys?> GetAsync(string tenantId, string clientId, bool refresh, CancellationToken cancellationToken);
}
