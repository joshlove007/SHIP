using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// The broker's own permission to read userinfo. <see cref="OidcIdTokenOperation"/> issues one only after the session,
/// account, app, group, <c>max_age</c> and second factor checks pass, bound to that person, app and scopes, and
/// <see cref="OidcUserInfoOperation"/> reads nothing without it, so a compromised portal can't choose whose account it reads.
/// Only hashes are held, in memory: there's one broker, and after its restart the app signs in again.
/// </summary>
public sealed class OidcUserInfoProofs(TimeProvider time)
{
    /// <summary>The 60 second code plus the 5 minute access token, with a minute to spare.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(7);

    private const int MaxProofs = 20_000;

    private readonly Dictionary<string, Grant> _grants = new(StringComparer.Ordinal);
    private readonly Queue<string> _oldest = new();
    private readonly Lock _gate = new();

    /// <summary>A new random proof for this person, app and scopes.</summary>
    public string Issue(string subject, string clientId, IReadOnlyList<string> scopes)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        var proof = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var key = Key(proof);
        var now = time.GetUtcNow();
        lock (_gate)
        {
            // All live equally long, so the oldest expires first. A flood pushes out the oldest and never grows the table.
            while (_oldest.TryPeek(out var oldest) && (_grants.Count >= MaxProofs || _grants[oldest].ExpiresAt <= now))
            {
                _grants.Remove(_oldest.Dequeue());
            }

            _grants.Add(key, new Grant(subject, clientId, [.. scopes], now + Lifetime));
            _oldest.Enqueue(key);
        }

        return proof;
    }

    /// <summary>Whether <paramref name="proof"/> is a live one issued for exactly this person, app and set of scopes.</summary>
    public bool Allows(string? proof, string subject, string clientId, IReadOnlyList<string> scopes)
    {
        if (proof is not { Length: 43 })
        {
            return false;
        }

        var key = Key(proof);
        lock (_gate)
        {
            return _grants.TryGetValue(key, out var grant) && grant.ExpiresAt > time.GetUtcNow() &&
                grant.Subject == subject && grant.ClientId == clientId && grant.Scopes.SetEquals(scopes);
        }
    }

    // Domain separated: the hash of a userinfo proof and nothing else.
    private static string Key(string proof) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("ship-oidc-userinfo\n" + proof)));

    private sealed record Grant(string Subject, string ClientId, HashSet<string> Scopes, DateTimeOffset ExpiresAt);
}
