using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Portal.Oidc;

/// <summary>What an authorization code stands for, until the app exchanges it (once, within a minute).</summary>
/// <param name="IdToken">The ID token the broker signed when the person was at SHIP.</param>
/// <param name="Subject">Its <c>sub</c>.</param>
/// <param name="CodeChallenge">The app's PKCE S256 challenge.</param>
/// <param name="UserInfoProof">The broker's permission to read their userinfo, passed on to the access token.</param>
internal sealed record OidcCodeGrant(
    string ClientId, string RedirectUri, string CodeChallenge, string IdToken, string Subject, IReadOnlyList<string> Scopes, DateTimeOffset ExpiresAt,
    string? UserInfoProof = null, string? Session = null)
{
    public override string ToString() => $"{nameof(OidcCodeGrant)} {{ ClientId = {ClientId} }}";
}

/// <summary>
/// What an access token stands for, for five minutes. For userinfo (the default): the person, the app and the broker's proof. For the
/// directory feed (<see cref="FeedAudience"/>): the app and the broker's feed proof, with no person. A token is only good for the
/// audience it was made for.
/// </summary>
internal sealed record OidcAccessGrant(
    string ClientId, string Subject, IReadOnlyList<string> Scopes, DateTimeOffset ExpiresAt, string? UserInfoProof = null, string Audience = OidcAccessGrant.UserInfoAudience)
{
    public const string UserInfoAudience = "userinfo";
    public const string FeedAudience = "directory-feed";
    public const string SessionActivityAudience = "session-activity";

    /// <summary>The only scope of the client credentials grant.</summary>
    public const string FeedScope = "ship.directory.read";

    public override string ToString() => $"{nameof(OidcAccessGrant)} {{ ClientId = {ClientId} }}";
}

/// <summary>
/// Authorization codes and access tokens, in the portal's memory only (SHIP runs as one instance; a restart drops them and
/// the app signs in again). Both are 256 random bits, kept by their SHA-256 so the values themselves are never stored; a
/// code works once, within <see cref="CodeLifetime"/>. Each table is bounded, so a flood can't grow it.
/// </summary>
internal sealed class OidcGrants(TimeProvider time)
{
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan AccessTokenLifetime = TimeSpan.FromMinutes(5);

    private const int MaxCodes = 5_000;
    private const int MaxAccessTokens = 20_000;

    private readonly ConcurrentDictionary<string, OidcCodeGrant> _codes = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, OidcAccessGrant> _accessTokens = new(StringComparer.Ordinal);

    /// <summary>A new code for <paramref name="grant"/>, or null when too many are waiting.</summary>
    public string? IssueCode(Func<DateTimeOffset, OidcCodeGrant> grant) =>
        Issue(_codes, MaxCodes, grant(time.GetUtcNow() + CodeLifetime), entry => entry.ExpiresAt);

    /// <summary>The code's grant without using it up, or null when it isn't a live code.</summary>
    public OidcCodeGrant? FindCode(string code) =>
        _codes.TryGetValue(Key(code), out var grant) && grant.ExpiresAt > time.GetUtcNow() ? grant : null;

    /// <summary>Uses the code up: its grant the first time, null ever after (or once it expired).</summary>
    public OidcCodeGrant? TakeCode(string code) =>
        _codes.TryRemove(Key(code), out var grant) && grant.ExpiresAt > time.GetUtcNow() ? grant : null;

    /// <summary>A new access token for <paramref name="grant"/>, or null when too many are live.</summary>
    public string? IssueAccessToken(Func<DateTimeOffset, OidcAccessGrant> grant) =>
        Issue(_accessTokens, MaxAccessTokens, grant(time.GetUtcNow() + AccessTokenLifetime), entry => entry.ExpiresAt);

    /// <summary>The access token's grant while it's live, or null. Only userinfo's: a directory feed token is no use here.</summary>
    public OidcAccessGrant? FindAccessToken(string token) => FindAccessToken(token, OidcAccessGrant.UserInfoAudience);

    /// <summary>The access token's grant while it's live and made for <paramref name="audience"/>, or null.</summary>
    public OidcAccessGrant? FindAccessToken(string token, string audience) =>
        _accessTokens.TryGetValue(Key(token), out var grant) && grant.ExpiresAt > time.GetUtcNow() && grant.Audience == audience ? grant : null;

    private string? Issue<T>(ConcurrentDictionary<string, T> table, int max, T grant, Func<T, DateTimeOffset> expires)
    {
        var now = time.GetUtcNow();
        if (table.Count >= max)
        {
            foreach (var (key, entry) in table)
            {
                if (expires(entry) <= now)
                {
                    table.TryRemove(key, out _);
                }
            }

            if (table.Count >= max)
            {
                return null;
            }
        }

        var value = System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        table[Key(value)] = grant;
        return value;
    }

    private static string Key(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
