using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// Client secrets: 256 random bits made by the broker, shown to the admin once, and kept only as their SHA-256. A hash of a
/// value that random can't be turned back into it, so it isn't itself a secret and lives in policy.json. Settings only saves a
/// new hash this class handed out moments before, so nobody (not even an admin's own browser) can choose a secret.
/// </summary>
public sealed class OidcClientSecrets(TimeProvider time)
{
    /// <summary>How long a new hash may take to be saved.</summary>
    private static readonly TimeSpan IssuedFor = TimeSpan.FromMinutes(5);

    private const int MaxIssued = 100;

    private readonly ConcurrentDictionary<string, DateTimeOffset> _issued = new(StringComparer.Ordinal);

    /// <summary>A new secret (43 base64url characters) and its hash, which <see cref="IsIssued"/> then accepts for a few minutes.</summary>
    public (string Secret, string Hash) Create()
    {
        var secret = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var hash = Hash(secret);
        var now = time.GetUtcNow();
        foreach (var (old, issuedAt) in _issued)
        {
            if (now - issuedAt > IssuedFor)
            {
                _issued.TryRemove(old, out _);
            }
        }

        if (_issued.Count >= MaxIssued)
        {
            throw new InvalidOperationException("Too many new client secrets at once. Try again in a few minutes.");
        }

        _issued[hash] = now;
        return (secret, hash);
    }

    /// <summary>Whether <paramref name="hash"/> is one <see cref="Create"/> handed out in the last few minutes.</summary>
    public bool IsIssued(string hash) =>
        _issued.TryGetValue(hash, out var issuedAt) && time.GetUtcNow() - issuedAt <= IssuedFor;

    /// <summary>Forgets a hash once it's saved (or the save failed), so it can't be saved a second time.</summary>
    public void Forget(string hash) => _issued.TryRemove(hash, out _);

    /// <summary>How a secret is stored: SHA-256 of its UTF-8 text, as 64 lowercase hex digits.</summary>
    public static string Hash(string secret) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
}
