using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Channel;

/// <summary>
/// The accounts the portal saw with an authenticator app (confirmed by the broker), sent with every sign-in so the broker
/// can tell an authenticator it lost (its data folder or key gone) from one never set up. Each account is sent as
/// <see cref="Hash"/> of its SID, so the whole list fits in a request; the broker checks the SID of the account it
/// resolved, whichever name was typed. It can only make sign-in stricter: an entry the broker has no authenticator for
/// refuses that account, and a wrong entry (or a hash that happens to collide, about one in 2^64) means a refusal, never a
/// way in. When the portal remembers more than <see cref="MaxEntries"/>, it sends none and sets <see cref="TooMany"/>,
/// and the broker refuses every account it has no authenticator for.
/// </summary>
public sealed record RememberedEnrollments(IReadOnlyList<string> Hashes, bool TooMany = false)
{
    public const int MaxEntries = 100_000;

    /// <summary>The length of one <see cref="Hash"/>.</summary>
    public const int HashLength = 11;

    /// <summary>The first 8 bytes of SHA-256 over the SID in upper case, base64url: 11 characters.</summary>
    public static string Hash(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        return Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(sid.ToUpperInvariant())).AsSpan(0, 8));
    }

    public bool Includes(string sid) => TooMany || Hashes.Contains(Hash(sid), StringComparer.Ordinal);

    public override string ToString() => $"{nameof(RememberedEnrollments)} {{ Count = {Hashes.Count}, TooMany = {TooMany} }}";
}