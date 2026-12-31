using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>
/// The broker's own permission to read the directory feed for one app. It's issued only when the app's client secret checked out
/// and an admin had turned the feed on for it, lives as long as the access token it goes with (with a minute to spare), and every
/// feed read needs it, so a compromised portal can't read the feed without an app having asked. Only hashes are held, in memory:
/// there's one broker, and after its restart the app asks for a token again.
/// </summary>
public sealed class DirectoryFeedProofs(TimeProvider time)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(6);

    /// <summary>One app's live proofs: an app asks for a token every few minutes, not many a second.</summary>
    public const int MaxPerClient = 50;

    public const int MaxProofs = 5_000;

    private readonly Dictionary<string, Grant> _grants = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    /// <summary>A new random proof for this app.</summary>
    public string Issue(string clientId)
    {
        var proof = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var now = time.GetUtcNow();
        lock (_gate)
        {
            foreach (var old in _grants.Where(pair => pair.Value.ExpiresAt <= now).Select(pair => pair.Key).ToList())
            {
                _grants.Remove(old);
            }

            // One app asking over and over only pushes out its own, never another app's.
            var theirs = _grants.Where(pair => pair.Value.ClientId == clientId).OrderBy(pair => pair.Value.ExpiresAt).ToList();
            if (theirs.Count >= MaxPerClient)
            {
                _grants.Remove(theirs[0].Key);
            }

            if (_grants.Count >= MaxProofs)
            {
                _grants.Remove(_grants.MinBy(pair => pair.Value.ExpiresAt).Key);
            }

            _grants.Add(Key(proof), new Grant(clientId, now + Lifetime));
        }

        return proof;
    }

    /// <summary>Whether <paramref name="proof"/> is a live one issued for exactly this app.</summary>
    public bool Allows(string? proof, string clientId)
    {
        if (proof is not { Length: 43 })
        {
            return false;
        }

        lock (_gate)
        {
            return _grants.TryGetValue(Key(proof), out var grant) && grant.ExpiresAt > time.GetUtcNow() && grant.ClientId == clientId;
        }
    }

    // Domain separated: the hash of a feed proof and nothing else.
    private static string Key(string proof) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("ship-directory-feed\n" + proof)));

    private sealed record Grant(string ClientId, DateTimeOffset ExpiresAt);
}
