using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Ship.Portal.Auth;

namespace Ship.Portal.Oidc;

/// <summary>
/// Proof that the person signed in again for one authorization request (<c>prompt=login</c>, <c>max_age</c>, a missing second
/// factor). SHIP sends them to sign in with a demand in the return address: the request's fingerprint and when it was asked,
/// data-protected. Only a sign-in finished with that return address puts the demand's hash in its session cookie
/// (<see cref="ShipClaims.SignedInFor"/>), so an older session, or a made-up, borrowed or reused parameter, proves nothing.
/// </summary>
internal sealed class OidcReauthentication(IDataProtectionProvider protection, TimeProvider time)
{
    public const string Parameter = "ship_reauth";

    /// <summary>How long signing in (with a second step, or setting one up) may take.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);

    private const int MaxUsed = 5_000;

    // The purpose is new with every start of the portal: which demands got a code is only remembered in memory, while the
    // keys and sessions persist, so a demand from before a restart must not be readable.
    private readonly ITimeLimitedDataProtector _protector = protection
        .CreateProtector("Ship.Portal.Oidc.Reauthentication.v1", RandomNumberGenerator.GetHexString(32))
        .ToTimeLimitedDataProtector();

    private readonly ConcurrentDictionary<string, DateTimeOffset> _used = new(StringComparer.Ordinal);

    /// <summary>A sign-in made for this request.</summary>
    /// <param name="Key">The demand's hash.</param>
    /// <param name="Age">Whole seconds since it was demanded, rounded up with one to spare for the ticket's whole seconds:
    /// a <c>max_age</c> that every authentication since the demand meets.</param>
    public sealed record Proof(string Key, long Age, DateTimeOffset ExpiresAt);

    private sealed record Demand(string Request, DateTimeOffset At);

    /// <summary>Whether a request's parameter is <see cref="Parameter"/>: in any case, as query keys are read that way.</summary>
    public static bool IsParameter(string key) => string.Equals(key, Parameter, StringComparison.OrdinalIgnoreCase);

    /// <summary>Parameters SHIP adds to a request on its way back, which aren't part of what the app asked.</summary>
    public static bool IsOwnParameter(string key) => IsParameter(key) || string.Equals(key, OidcContinue.Parameter, StringComparison.OrdinalIgnoreCase);

    /// <summary>What names an authorization request: every parameter but SHIP's own, in a fixed order.</summary>
    public static string Fingerprint(IReadOnlyDictionary<string, StringValues> parameters) =>
        Hash(QueryString.Create(parameters.Where(pair => !IsOwnParameter(pair.Key))
            .OrderBy(pair => pair.Key, StringComparer.Ordinal)
            .SelectMany(pair => pair.Value.Select(value => KeyValuePair.Create(pair.Key, value)))).Value ?? string.Empty);

    /// <summary>A new demand for the request, for the return address's <see cref="Parameter"/>.</summary>
    public string Ask(string fingerprint) =>
        _protector.Protect(JsonSerializer.Serialize(new Demand(fingerprint, time.GetUtcNow())), Lifetime);

    /// <summary>The proof that <paramref name="user"/>'s session was signed in for this request's <paramref name="demand"/>, or null.</summary>
    public Proof? Check(ClaimsPrincipal user, string demand, string fingerprint)
    {
        var key = Hash(demand);
        if (!string.Equals(user.FindFirstValue(ShipClaims.SignedInFor), key, StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            if (JsonSerializer.Deserialize<Demand>(_protector.Unprotect(demand)) is not { } asked || asked.Request != fingerprint)
            {
                return null;
            }

            var elapsed = time.GetUtcNow() - asked.At;
            return elapsed < TimeSpan.Zero || elapsed >= Lifetime
                ? null
                : new Proof(key, (long)Math.Ceiling(elapsed.TotalSeconds) + 1, asked.At + Lifetime);
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return null;
        }
    }

    /// <summary>Uses the proof up: false when it already got a code (or too many are waiting to expire).</summary>
    public bool Use(Proof proof)
    {
        if (_used.Count >= MaxUsed)
        {
            var now = time.GetUtcNow();
            foreach (var (key, expires) in _used)
            {
                if (expires <= now)
                {
                    _used.TryRemove(key, out _);
                }
            }
        }

        return _used.Count < MaxUsed && _used.TryAdd(proof.Key, proof.ExpiresAt);
    }

    /// <summary>For a sign-in that goes on to <paramref name="returnUrl"/>: the demand it answers, hashed, or null.</summary>
    public static string? DemandIn(string returnUrl) =>
        returnUrl.StartsWith(OidcEndpoints.AuthorizePath + "?", StringComparison.Ordinal) &&
        QueryHelpers.ParseQuery(returnUrl[OidcEndpoints.AuthorizePath.Length..]).TryGetValue(Parameter, out var values) &&
        values.Count == 1 && values[0] is { Length: > 0 } demand
            ? Hash(demand)
            : null;

    private static string Hash(string value) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
