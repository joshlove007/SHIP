using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Ship.Channel;

namespace Ship.Broker.Core.Entra;

/// <summary>
/// Checks an Entra ID token the portal passed on, trusting nothing the portal says about it: the signature against the
/// tenant's published keys (refetched once when the token names a key the broker doesn't have), the issuer and <c>tid</c>
/// against the configured tenant, the audience against the configured app, the lifetime with a small clock skew, the
/// nonce, guest accounts, and that the token wasn't used before.
/// </summary>
public sealed class EntraTokenValidator(IEntraMetadata metadata, EntraTokenReplayCache replay, TimeProvider timeProvider)
{
    public const int MaxTokenLength = 16 * 1024;

    /// <summary>The portal redeems the code and passes the token on at once; anything older has been sitting somewhere.</summary>
    public static readonly TimeSpan MaxTokenAge = TimeSpan.FromMinutes(10);

    public static readonly TimeSpan ClockSkew = ReplayGuard.AllowedClockSkew;

    private static readonly JsonWebTokenHandler Handler = new();

    public async Task<EntraTokenCheck> ValidateAsync(string idToken, string expectedNonce, EntraSignInPolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (string.IsNullOrEmpty(idToken) || idToken.Length > MaxTokenLength || !Handler.CanReadToken(idToken))
        {
            return EntraTokenCheck.Refused("not a JSON web token");
        }

        string? keyId;
        try
        {
            keyId = Handler.ReadJsonWebToken(idToken).Kid;
        }
        catch (Exception ex) when (ex is ArgumentException or SecurityTokenException)
        {
            return EntraTokenCheck.Refused("not a JSON web token");
        }

        var tenant = policy.NormalizedTenantId;
        var client = policy.NormalizedClientId;
        var keys = await metadata.GetAsync(tenant, client, refresh: false, cancellationToken);
        if (keys is not null && !string.IsNullOrEmpty(keyId) && !keys.SigningKeys.Any(key => key.KeyId == keyId))
        {
            // Microsoft rotates its signing keys; a token signed with a new one is the signal to fetch them again.
            keys = await metadata.GetAsync(tenant, client, refresh: true, cancellationToken) ?? keys;
        }

        if (keys is null)
        {
            return new EntraTokenCheck(null, "the tenant's signing keys couldn't be fetched", KeysUnavailable: true);
        }

        var issuer = EntraSignIn.Issuer(tenant);
        if (!string.Equals(keys.Issuer, issuer, StringComparison.OrdinalIgnoreCase))
        {
            return EntraTokenCheck.Refused($"the tenant's metadata names the issuer '{keys.Issuer}' instead of '{issuer}'");
        }

        var result = await Handler.ValidateTokenAsync(idToken, new TokenValidationParameters
        {
            ValidIssuer = issuer,
            ValidAudience = policy.NormalizedClientId,
            IssuerSigningKeys = keys.SigningKeys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            RequireSignedTokens = true,
            RequireAudience = true,
            TryAllIssuerSigningKeys = false,
            // Checked below against the broker's clock, which tests can control.
            ValidateLifetime = false,
            RequireExpirationTime = false,
        });
        if (!result.IsValid || result.SecurityToken is not JsonWebToken token)
        {
            return EntraTokenCheck.Refused(Describe(result.Exception));
        }

        var now = timeProvider.GetUtcNow();
        if (!TryGetTime(token, JwtRegisteredClaimNames.Exp, out var expires) || expires + ClockSkew <= now)
        {
            return EntraTokenCheck.Refused("it has expired");
        }

        if (TryGetTime(token, JwtRegisteredClaimNames.Nbf, out var notBefore) && notBefore - ClockSkew > now)
        {
            return EntraTokenCheck.Refused("it isn't valid yet (check the DC's clock)");
        }

        if (!TryGetTime(token, JwtRegisteredClaimNames.Iat, out var issuedAt) || issuedAt - ClockSkew > now || now - issuedAt > MaxTokenAge + ClockSkew)
        {
            return EntraTokenCheck.Refused("it was issued too long ago or in the future");
        }

        if (!token.TryGetPayloadValue<string>("tid", out var tid) || !string.Equals(tid, tenant, StringComparison.OrdinalIgnoreCase))
        {
            return EntraTokenCheck.Refused("it belongs to a different tenant (tid)");
        }

        if (!token.TryGetPayloadValue<string>(JwtRegisteredClaimNames.Nonce, out var nonce) || !FixedTimeEquals(nonce, expectedNonce))
        {
            return EntraTokenCheck.Refused("its nonce doesn't match the sign-in the portal started");
        }

        // Guests and other external accounts carry the identity provider that really signed them in.
        if (token.TryGetPayloadValue<string>("idp", out var idp) && !string.IsNullOrEmpty(idp) && !string.Equals(idp, issuer, StringComparison.OrdinalIgnoreCase))
        {
            return EntraTokenCheck.Refused("it's for a guest or external account");
        }

        DateTimeOffset? authenticatedAt = null;
        if (TryGetTime(token, "auth_time", out var authTime))
        {
            if (authTime - ClockSkew > now)
            {
                return EntraTokenCheck.Refused("its auth_time is in the future");
            }

            authenticatedAt = authTime > now ? now : authTime;
        }

        if (!replay.TryUse(idToken, expires + ClockSkew))
        {
            return EntraTokenCheck.Refused("it was already used to sign in");
        }

        return new EntraTokenCheck(
            new EntraIdentity(
                Text(token, "oid"),
                Text(token, "onprem_sid"),
                Text(token, "upn"),
                Text(token, "preferred_username"),
                authenticatedAt,
                [.. token.Claims.Where(claim => claim.Type == "amr").Select(claim => claim.Value)]),
            null);
    }

    private static string? Text(JsonWebToken token, string claim) =>
        token.TryGetPayloadValue<string>(claim, out var value) && !string.IsNullOrWhiteSpace(value) ? value.Trim() : null;

    private static bool TryGetTime(JsonWebToken token, string claim, out DateTimeOffset value)
    {
        value = default;
        if (!token.TryGetPayloadValue<long>(claim, out var seconds) || seconds <= 0 || seconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
        {
            return false;
        }

        value = DateTimeOffset.FromUnixTimeSeconds(seconds);
        return true;
    }

    private static bool FixedTimeEquals(string? actual, string expected) =>
        actual is not null && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(actual), Encoding.UTF8.GetBytes(expected));

    private static string Describe(Exception? exception) => exception switch
    {
        SecurityTokenInvalidAudienceException => "it was issued to a different app (audience)",
        SecurityTokenInvalidIssuerException => "it was issued by a different tenant (issuer)",
        SecurityTokenSignatureKeyNotFoundException => "it's signed with a key the tenant doesn't publish",
        SecurityTokenInvalidSignatureException => "its signature doesn't verify",
        SecurityTokenInvalidAlgorithmException => "it uses an unexpected signing algorithm",
        _ => "it couldn't be read or verified",
    };
}
