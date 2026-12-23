using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>The checks an authorization request gets before anyone's session is looked at, shared by the check and the signing.</summary>
internal static class OidcAuthorizeRules
{
    /// <summary>
    /// The registered app with a secret, when <paramref name="redirectUri"/> is exactly one of its redirect URIs and
    /// <paramref name="scopes"/> has <c>openid</c> and only scopes it may have; otherwise the error code.
    /// </summary>
    public static (OidcClient? Client, string? ErrorCode) Check(OidcClientsPolicy settings, string clientId, string redirectUri, IReadOnlyList<string> scopes)
    {
        if (settings.Find(clientId) is not { ClientSecretHash: { Length: > 0 } } client)
        {
            return (null, OidcErrorCodes.UnknownClient);
        }

        if (!client.RedirectUris.Contains(redirectUri, StringComparer.Ordinal))
        {
            return (null, OidcErrorCodes.InvalidRedirectUri);
        }

        return scopes.Contains(OidcScopes.OpenId, StringComparer.Ordinal) && scopes.All(scope => client.AllowedScopes.Contains(scope, StringComparer.Ordinal))
            ? (client, null)
            : (client, OidcErrorCodes.InvalidScope);
    }

    public static bool IsValidRequest(string? clientId, string? redirectUri, IReadOnlyList<string>? scopes, string? hint) =>
        clientId is { Length: > 0 and <= OidcClient.MaxClientIdLength } && !clientId.Any(char.IsControl) &&
        redirectUri is { Length: > 0 and <= OidcIdTokenRequest.MaxRedirectUriLength } &&
        scopes is { Count: > 0 and <= OidcIdTokenRequest.MaxScopes } && scopes.All(scope => scope is { Length: > 0 and <= 32 }) &&
        hint is null or { Length: > 0 and <= OidcIdTokenRequest.MaxHintLength };

    /// <summary>
    /// The <c>sub</c> of <paramref name="hint"/> when it's an RS256 ID token this provider signed (with a key it still publishes)
    /// for <paramref name="issuer"/> and with <paramref name="clientId"/> in its <c>aud</c>; null when it isn't. Its lifetime
    /// doesn't matter: a hint is usually an expired token (suite sign-in profile §2.7, rule 1). Anything malformed (bad
    /// base64url, JSON, a string that isn't valid UTF-16) is just "not a hint".
    /// </summary>
    /// <exception cref="OidcKeyException">The keys can't be read, so no one can tell.</exception>
    public static string? HintSubject(OidcKeyRing keys, string issuer, string clientId, string hint)
    {
        var parts = hint.Split('.');
        if (parts.Length != 3)
        {
            return null;
        }

        try
        {
            using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0]));
            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
            var claims = payload.RootElement;
            if (header.RootElement.ValueKind != JsonValueKind.Object || claims.ValueKind != JsonValueKind.Object ||
                !header.RootElement.TryGetProperty("alg", out var alg) || alg.ValueKind != JsonValueKind.String || alg.GetString() != "RS256" ||
                !header.RootElement.TryGetProperty("kid", out var kid) || kid.ValueKind != JsonValueKind.String ||
                !claims.TryGetProperty("iss", out var iss) || iss.ValueKind != JsonValueKind.String || iss.GetString() != issuer ||
                !claims.TryGetProperty("aud", out var aud) || !HasAudience(aud, clientId) ||
                !claims.TryGetProperty("sub", out var sub) || sub.ValueKind != JsonValueKind.String || sub.GetString() is not { Length: > 0 and <= 64 } subject)
            {
                return null;
            }

            return keys.Verify(kid.GetString()!, Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Base64Url.DecodeFromChars(parts[2])) ? subject : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException or CryptographicException or InvalidOperationException)
        {
            return null;
        }
    }

    private static bool HasAudience(JsonElement aud, string clientId) => aud.ValueKind switch
    {
        JsonValueKind.String => aud.GetString() == clientId,
        JsonValueKind.Array => aud.EnumerateArray().Any(value => value.ValueKind == JsonValueKind.String && value.GetString() == clientId),
        _ => false,
    };
}

/// <summary>
/// <see cref="OidcOperations.CheckAuthorize"/>: whether an authorization request names a registered app, one of its exact
/// redirect URIs, scopes it may have, and a usable <c>id_token_hint</c>. Anonymous, and it reads no directory: the portal
/// asks before it decides where errors may be sent (never to an address the app didn't register).
/// </summary>
public sealed class OidcAuthorizeCheckOperation(IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, OidcKeyRing keys) : IBrokerOperation
{
    public string Name => OidcOperations.CheckAuthorize;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcAuthorizeCheckRequest>(request, out var input) ||
            !OidcAuthorizeRules.IsValidRequest(input.ClientId, input.RedirectUri, input.Scopes, input.IdTokenHint))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return Task.FromResult(refused);
        }

        var (client, error) = OidcAuthorizeRules.Check(settings!, input.ClientId, input.RedirectUri, input.Scopes);
        if (error is not null)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, error, error == OidcErrorCodes.InvalidScope
                ? "The app asked for scopes it may not have, or without openid."
                : "No app is registered with that client ID and redirect URI."));
        }

        string? subject = null;
        try
        {
            if (input.IdTokenHint is { } hint && (subject = OidcAuthorizeRules.HintSubject(keys, settings!.Issuer!, client!.ClientId, hint)) is null)
            {
                return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidHint, "The id_token_hint isn't an ID token SHIP signed for this app."));
            }
        }
        catch (OidcKeyException ex)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, ex.ErrorCode, ex.Message));
        }

        return Task.FromResult(BrokerResponse.Ok(request.Id, new OidcAuthorizeCheckResult(client!.ClientId, client.Name, subject)));
    }
}

/// <summary>
/// <see cref="OidcOperations.AuthenticateClient"/>: whether a client secret is the app's, by its SHA-256 compared in constant
/// time with the stored hash. Anonymous (the token endpoint's client authentication); an unknown app costs the same hash.
/// </summary>
public sealed partial class OidcClientAuthenticateOperation(IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, ILogger<OidcClientAuthenticateOperation> logger) : IBrokerOperation
{
    private const int MaxSecretLength = 256;

    public string Name => OidcOperations.AuthenticateClient;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcClientAuthenticateRequest>(request, out var input) ||
            input.ClientId is not { Length: > 0 and <= OidcClient.MaxClientIdLength } clientId || clientId.Any(char.IsControl) ||
            input.Secret is not { Length: > 0 and <= MaxSecretLength } secret)
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return Task.FromResult(refused);
        }

        var given = SHA256.HashData(Encoding.UTF8.GetBytes(secret));
        var stored = settings!.Find(clientId)?.ClientSecretHash is { Length: 64 } hash ? Convert.FromHexString(hash) : new byte[given.Length];
        if (CryptographicOperations.FixedTimeEquals(given, stored) && settings.Find(clientId) is not null)
        {
            return Task.FromResult(BrokerResponse.Ok(request.Id, new OidcClientAuthenticateResult(clientId)));
        }

        LogRefused(logger, clientId);
        return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidClient, "The client ID or secret isn't right."));
    }

    [LoggerMessage(EventId = 8423, Level = LogLevel.Warning, Message = "The token endpoint refused a client secret for the app {Client}.")]
    private static partial void LogRefused(ILogger logger, string client);
}
