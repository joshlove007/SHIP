using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Tokens;
using Ship.Broker.Core.Entra;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>
/// A stand-in for Microsoft Entra ID with locally generated RSA keys: it serves the tenant's metadata and key set to the
/// broker's real <see cref="EntraMetadata"/> (as its document retriever, so nothing goes over the network) and mints ID
/// tokens the way Entra does.
/// </summary>
internal sealed class FakeEntra : IDocumentRetriever
{
    public const string TenantId = "11111111-2222-3333-4444-555555555555";
    public const string ClientId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    private static readonly string[] SigningAlgorithms = ["RS256"];

    private readonly List<RsaSecurityKey> _published = [];
    private readonly List<RsaSecurityKey> _appKeys = [];
    private int _metadataFetches;

    public FakeEntra()
    {
        SigningKey = NewKey("key-1");
        _published.Add(SigningKey);
    }

    public static string Issuer => EntraSignIn.Issuer(TenantId);

    public static string JwksUri => $"{EntraSignIn.Authority}/{TenantId}/discovery/v2.0/keys";

    /// <summary>The app's own key set, which Entra links from the metadata asked for with <c>appid</c>.</summary>
    public static string AppJwksUri => $"{JwksUri}?appid={ClientId}";

    private static string TenantMetadataAddress => $"{EntraSignIn.Authority}/{TenantId}/v2.0/.well-known/openid-configuration";

    /// <summary>The policy.json settings that point the broker at this tenant and app.</summary>
    public static Dictionary<string, string?> Policy() => new()
    {
        ["EntraSignIn:Enabled"] = "true",
        ["EntraSignIn:TenantId"] = TenantId,
        ["EntraSignIn:ClientId"] = ClientId,
    };

    /// <summary>The key new tokens are signed with.</summary>
    public RsaSecurityKey SigningKey { get; private set; }

    public int MetadataFetches => Volatile.Read(ref _metadataFetches);

    /// <summary>Makes every fetch fail, like a DC without outbound HTTPS.</summary>
    public bool Unreachable { get; set; }

    public static RsaSecurityKey NewKey(string keyId) => new(RSA.Create(2048)) { KeyId = keyId };

    /// <summary>Starts signing with a new key, which the key set only lists from the next fetch on (like a rotation).</summary>
    public void Rotate(string keyId)
    {
        SigningKey = NewKey(keyId);
        _published.Add(SigningKey);
    }

    /// <summary>
    /// Gives the app its own signing key, as SAML single sign-on or a claims-mapping policy does in Entra: tokens are
    /// signed with it, and only the key set asked for with <c>appid</c> lists it (and then only it).
    /// </summary>
    public void UseAppSigningKey(string keyId)
    {
        SigningKey = NewKey(keyId);
        _appKeys.Add(SigningKey);
    }

    /// <summary>The claims Entra puts in an ID token for Jordan, for the portal session <paramref name="portalSessionId"/>.</summary>
    public static Dictionary<string, object> Claims(DateTimeOffset now, string portalSessionId = TestBroker.PortalSession) => new()
    {
        ["iss"] = Issuer,
        ["aud"] = ClientId,
        ["tid"] = TenantId,
        ["iat"] = now.ToUnixTimeSeconds(),
        ["nbf"] = now.ToUnixTimeSeconds(),
        ["exp"] = now.AddHours(1).ToUnixTimeSeconds(),
        ["auth_time"] = now.AddMinutes(-1).ToUnixTimeSeconds(),
        ["nonce"] = EntraSignIn.NonceFor(portalSessionId),
        ["oid"] = "99999999-8888-7777-6666-555555555555",
        ["sub"] = "pairwise-subject",
        ["name"] = "Jordan Langley",
        ["preferred_username"] = FakeDirectory.Jordan.UserPrincipalName,
        ["upn"] = FakeDirectory.Jordan.UserPrincipalName,
        ["onprem_sid"] = FakeDirectory.Jordan.Sid,
        ["amr"] = new[] { "pwd" },
        ["ver"] = "2.0",
        // Entra gives every token a unique id, so two tokens are never the same string.
        ["uti"] = Guid.NewGuid().ToString("N"),
    };

    /// <summary>A signed ID token with <paramref name="claims"/>, by default with <see cref="SigningKey"/>.</summary>
    public string IdToken(IDictionary<string, object> claims, SecurityKey? signWith = null)
    {
        var handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };
        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims,
            SigningCredentials = new SigningCredentials(signWith ?? SigningKey, SecurityAlgorithms.RsaSha256),
        });
    }

    public Task<string> GetDocumentAsync(string address, CancellationToken cancel)
    {
        if (Unreachable)
        {
            throw new IOException("No route to login.microsoftonline.com.");
        }

        var appMetadata = address == $"{TenantMetadataAddress}?appid={ClientId}";
        if (appMetadata || address == TenantMetadataAddress)
        {
            Interlocked.Increment(ref _metadataFetches);
            return Task.FromResult(JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["issuer"] = Issuer,
                ["jwks_uri"] = appMetadata ? AppJwksUri : JwksUri,
                ["authorization_endpoint"] = $"{EntraSignIn.Authority}/{TenantId}/oauth2/v2.0/authorize",
                ["token_endpoint"] = $"{EntraSignIn.Authority}/{TenantId}/oauth2/v2.0/token",
                ["id_token_signing_alg_values_supported"] = SigningAlgorithms,
            }));
        }

        if (address == JwksUri || address == AppJwksUri)
        {
            var keys = (address == AppJwksUri && _appKeys.Count > 0 ? _appKeys : _published).Select(key =>
            {
                var parameters = key.Rsa.ExportParameters(includePrivateParameters: false);
                return new Dictionary<string, string>
                {
                    ["kty"] = "RSA",
                    ["use"] = "sig",
                    ["kid"] = key.KeyId,
                    ["n"] = Base64Url.EncodeToString(parameters.Modulus),
                    ["e"] = Base64Url.EncodeToString(parameters.Exponent),
                };
            });
            return Task.FromResult(JsonSerializer.Serialize(new { keys }));
        }

        throw new IOException($"Unexpected address {address}.");
    }
}
