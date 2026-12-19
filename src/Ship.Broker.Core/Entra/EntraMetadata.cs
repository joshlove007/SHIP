using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Ship.Channel;

namespace Ship.Broker.Core.Entra;

/// <summary>
/// Fetches a tenant's OpenID Connect metadata and signing keys from <c>login.microsoftonline.com</c> over HTTPS (the
/// certificate is validated as usual), and keeps them for <see cref="CacheLifetime"/>. A token signed with a key that isn't
/// in the cache triggers one early refresh, at most every <see cref="MinimumRefreshInterval"/>.
/// </summary>
public sealed partial class EntraMetadata : IEntraMetadata, IDisposable
{
    public static readonly TimeSpan CacheLifetime = TimeSpan.FromHours(12);
    public static readonly TimeSpan MinimumRefreshInterval = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan RetryAfterFailure = TimeSpan.FromSeconds(30);

    private static readonly HttpClient SharedClient = new(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(15) })
    {
        Timeout = TimeSpan.FromSeconds(15),
    };

    private readonly IDocumentRetriever _retriever;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<EntraMetadata> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, Entry> _tenants = new(StringComparer.OrdinalIgnoreCase);

    public EntraMetadata(TimeProvider timeProvider, ILogger<EntraMetadata> logger)
        : this(new HttpDocumentRetriever(SharedClient) { RequireHttps = true }, timeProvider, logger)
    {
    }

    /// <param name="retriever">Fetches documents by URL; tests pass a fake so nothing goes over the network.</param>
    internal EntraMetadata(IDocumentRetriever retriever, TimeProvider timeProvider, ILogger<EntraMetadata> logger)
    {
        _retriever = retriever;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    /// <summary>
    /// The metadata document for <paramref name="tenantId"/> (v2.0 endpoints) as seen by the app <paramref name="clientId"/>.
    /// With <c>appid</c>, Entra points <c>jwks_uri</c> at the keys that app's tokens are really signed with: the tenant's
    /// keys, or the app's own signing key when it has one (SAML single sign-on or a claims-mapping policy).
    /// </summary>
    public static string MetadataAddress(string tenantId, string clientId) =>
        $"{EntraSignIn.Authority}/{tenantId}/v2.0/.well-known/openid-configuration?appid={Uri.EscapeDataString(clientId)}";

    public async Task<EntraTenantKeys?> GetAsync(string tenantId, string clientId, bool refresh, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(tenantId);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        var cacheKey = tenantId + "|" + clientId;
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var now = _timeProvider.GetUtcNow();
            if (_tenants.TryGetValue(cacheKey, out var cached) && cached is not null)
            {
                var fresh = cached.Keys is not null && now - cached.Fetched < (refresh ? MinimumRefreshInterval : CacheLifetime);
                var sinceAttempt = now - cached.Attempted;
                var waiting = sinceAttempt < RetryAfterFailure || (refresh && cached.Keys is not null && sinceAttempt < MinimumRefreshInterval);
                if (fresh || waiting)
                {
                    return cached.Keys;
                }
            }

            try
            {
                var configuration = await OpenIdConnectConfigurationRetriever.GetAsync(MetadataAddress(tenantId, clientId), _retriever, cancellationToken);
                var keys = new EntraTenantKeys(configuration.Issuer ?? string.Empty, [.. configuration.SigningKeys]);
                _tenants[cacheKey] = new Entry(keys, now, now);
                return keys;
            }
            catch (Exception ex) when (ex is IOException or HttpRequestException or ArgumentException or InvalidOperationException or System.Text.Json.JsonException ||
                                       (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                // Keys rotate slowly, so an older copy is better than refusing everyone while Microsoft is unreachable.
                LogMetadataUnavailable(_logger, ex, tenantId, cached?.Keys is null ? "none" : "the copy from " + cached.Fetched.ToString("u", System.Globalization.CultureInfo.InvariantCulture));
                _tenants[cacheKey] = new Entry(cached?.Keys, cached?.Fetched ?? now, now);
                return cached?.Keys;
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();

    [LoggerMessage(EventId = 1104, Level = LogLevel.Error,
        Message = "Couldn't fetch the Entra ID signing keys for tenant {Tenant} from login.microsoftonline.com; using {Fallback}. The DC needs outbound HTTPS to login.microsoftonline.com.")]
    private static partial void LogMetadataUnavailable(ILogger logger, Exception exception, string tenant, string fallback);

    private sealed record Entry(EntraTenantKeys? Keys, DateTimeOffset Fetched, DateTimeOffset Attempted);
}
