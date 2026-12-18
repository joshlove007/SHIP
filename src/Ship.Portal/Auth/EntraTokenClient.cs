using System.Text.Json;
using Microsoft.Extensions.Options;
using Ship.Channel;

namespace Ship.Portal.Auth;

/// <summary>
/// Redeems an authorization code at Microsoft's token endpoint for an ID token. The portal proves it's the registered app
/// with a client assertion signed by <see cref="EntraClientCertificate"/>, or with a client secret when one is configured.
/// The token isn't trusted here; the broker checks it.
/// </summary>
internal sealed partial class EntraTokenClient(
    IHttpClientFactory httpClients, EntraClientCertificate certificate, IOptions<EntraSignInOptions> options, ILogger<EntraTokenClient> logger)
{
    public const string HttpClientName = "entra";
    public const string Scope = "openid profile";
    private const string AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    public static string AuthorizeEndpoint(string tenantId) => $"{EntraSignIn.Authority}/{tenantId}/oauth2/v2.0/authorize";

    public static string TokenEndpoint(string tenantId) => $"{EntraSignIn.Authority}/{tenantId}/oauth2/v2.0/token";

    /// <returns>The raw ID token, or null (the reason is logged).</returns>
    public async Task<string?> RedeemCodeAsync(string tenantId, string clientId, string code, string codeVerifier, string redirectUri, CancellationToken cancellationToken)
    {
        var endpoint = TokenEndpoint(tenantId);
        var form = new Dictionary<string, string>
        {
            ["client_id"] = clientId,
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = codeVerifier,
            ["scope"] = Scope,
        };

        try
        {
            if (options.Value.ReadClientSecret() is { Length: > 0 } secret)
            {
                form["client_secret"] = secret;
            }
            else
            {
                form["client_assertion_type"] = AssertionType;
                form["client_assertion"] = certificate.CreateClientAssertion(clientId, endpoint);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            LogCredentialUnavailable(logger, ex);
            return null;
        }

        try
        {
            var client = httpClients.CreateClient(HttpClientName);
            using var content = new FormUrlEncodedContent(form);
            using var response = await client.PostAsync(new Uri(endpoint), content, cancellationToken);
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            var root = json.RootElement;
            if (response.IsSuccessStatusCode && root.ValueKind == JsonValueKind.Object &&
                root.TryGetProperty("id_token", out var idToken) && idToken.ValueKind == JsonValueKind.String && idToken.GetString() is { Length: > 0 } token)
            {
                return token;
            }

            // Entra's error and AADSTS numbers say what's wrong with the app registration (for example a certificate that
            // wasn't uploaded); they never contain the code or a credential.
            LogRedeemFailed(logger, (int)response.StatusCode, Text(root, "error") ?? "none", ErrorCodes(root));
            return null;
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            LogTokenEndpointUnreachable(logger, ex);
            return null;
        }
    }

    private static string? Text(JsonElement root, string name) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string ErrorCodes(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty("error_codes", out var codes) && codes.ValueKind == JsonValueKind.Array
            ? string.Join(", ", codes.EnumerateArray().Where(code => code.ValueKind == JsonValueKind.Number).Select(code => "AADSTS" + code.GetRawText()))
            : "none";

    [LoggerMessage(Level = LogLevel.Warning, Message = "Microsoft refused to redeem a sign-in code ({Status}): {Error} ({ErrorCodes}). Check the app registration's redirect URI and credentials.")]
    private static partial void LogRedeemFailed(ILogger logger, int status, string error, string errorCodes);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Couldn't reach Microsoft's token endpoint to finish a sign-in.")]
    private static partial void LogTokenEndpointUnreachable(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "The Entra client credential (certificate or secret file) couldn't be read.")]
    private static partial void LogCredentialUnavailable(ILogger logger, Exception exception);
}
