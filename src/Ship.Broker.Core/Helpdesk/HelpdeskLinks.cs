using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The "set your password" links the helpdesk sends. A token is 256 random bits, kept only as a hash and only in memory (a
/// broker restart ends every link), works until it expires, for one password, and for a few tries at one the domain refuses.
/// An account has at most one link: sending another ends the earlier one.
/// </summary>
public sealed class HelpdeskLinks(TimeProvider timeProvider)
{
    /// <summary>New passwords a link may try (refused by the domain or SHIP's rules) before it stops working.</summary>
    public const int MaxTries = 5;

    internal const int MaxTracked = 10_000;
    private const string Prefix = "h1.";

    private static readonly SearchValues<char> Base64UrlCharacters = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    private readonly Lock _gate = new();
    private readonly Dictionary<string, (HelpdeskLink Link, bool Claimed)> _links = new(StringComparer.Ordinal);

    /// <summary>A new link for the account, ending any earlier one; null when the table is full of live links.</summary>
    public (string Token, HelpdeskLink Link)? Issue(
        string helpdeskSid, string helpdeskName, Guid targetId, string targetSid, string samAccountName, string displayName, TimeSpan lifetime,
        (DateTimeOffset? LastSet, bool MustChange) passwordState = default, bool mayUnlock = false,
        bool fromAdmin = false, bool enrol = false)
    {
        Span<byte> secret = stackalloc byte[32];
        RandomNumberGenerator.Fill(secret);
        var token = Prefix + Base64Url.EncodeToString(secret);
        CryptographicOperations.ZeroMemory(secret);
        var link = new HelpdeskLink(Hash(token), helpdeskSid, helpdeskName, targetId, targetSid, samAccountName, displayName, timeProvider.GetUtcNow() + lifetime, MaxTries, passwordState, mayUnlock, fromAdmin, enrol);
        lock (_gate)
        {
            foreach (var earlier in _links.Where(entry => string.Equals(entry.Value.Link.TargetSid, targetSid, StringComparison.OrdinalIgnoreCase)).Select(entry => entry.Key).ToList())
            {
                _links.Remove(earlier);
            }

            if (_links.Count >= MaxTracked && !PruneExpired())
            {
                return null;
            }

            _links[link.Id] = (link, false);
            return (token, link);
        }
    }

    /// <summary>Ends the account's link, if it has one: its password was just set another way, or an admin cancelled it.</summary>
    /// <returns>True if there was one that still worked.</returns>
    public bool EndFor(string targetSid)
    {
        lock (_gate)
        {
            var found = _links.Where(entry => string.Equals(entry.Value.Link.TargetSid, targetSid, StringComparison.OrdinalIgnoreCase)).ToList();
            foreach (var entry in found)
            {
                _links.Remove(entry.Key);
            }

            return found.Any(entry => entry.Value.Link.ExpiresAt > timeProvider.GetUtcNow());
        }
    }

    /// <summary>The link the token belongs to while it still works, without using it.</summary>
    public HelpdeskLink? Find(string? token)
    {
        if (!IsWellFormed(token))
        {
            return null;
        }

        lock (_gate)
        {
            return Live(Hash(token!)) is { } entry ? entry.Link : null;
        }
    }

    /// <summary>
    /// Reserves the link, so a second request with the same token is refused while this one runs. Call <see cref="Spend"/>
    /// once the password was set (or the link must not be used again), or <see cref="Release"/> to let it be tried again.
    /// </summary>
    public HelpdeskLink? Claim(string? token)
    {
        if (!IsWellFormed(token))
        {
            return null;
        }

        lock (_gate)
        {
            if (Live(Hash(token!)) is not { Claimed: false } entry)
            {
                return null;
            }

            _links[entry.Link.Id] = (entry.Link, true);
            return entry.Link;
        }
    }

    public void Spend(HelpdeskLink link)
    {
        ArgumentNullException.ThrowIfNull(link);
        lock (_gate)
        {
            _links.Remove(link.Id);
        }
    }

    /// <param name="usedATry">The password was refused (a try used up); false when nothing was decided.</param>
    public void Release(HelpdeskLink link, bool usedATry)
    {
        ArgumentNullException.ThrowIfNull(link);
        lock (_gate)
        {
            if (!_links.TryGetValue(link.Id, out var entry))
            {
                return;
            }

            var tries = usedATry ? entry.Link.TriesLeft - 1 : entry.Link.TriesLeft;
            if (tries <= 0)
            {
                _links.Remove(link.Id);
            }
            else
            {
                _links[link.Id] = (entry.Link with { TriesLeft = tries }, false);
            }
        }
    }

    private (HelpdeskLink Link, bool Claimed)? Live(string id)
    {
        if (!_links.TryGetValue(id, out var entry))
        {
            return null;
        }

        if (entry.Link.ExpiresAt <= timeProvider.GetUtcNow())
        {
            _links.Remove(id);
            return null;
        }

        return entry;
    }

    private static bool IsWellFormed(string? token) =>
        token is { Length: > 3 and <= Channel.HelpdeskLinkRequest.MaxTokenLength } &&
        token.StartsWith(Prefix, StringComparison.Ordinal) &&
        token.AsSpan(Prefix.Length).ContainsAnyExcept(Base64UrlCharacters) is false;

    private static string Hash(string token)
    {
        var bytes = Encoding.UTF8.GetBytes(token);
        try
        {
            return Convert.ToHexString(SHA256.HashData(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <returns>True if room was made.</returns>
    private bool PruneExpired()
    {
        var now = timeProvider.GetUtcNow();
        foreach (var stale in _links.Where(entry => entry.Value.Link.ExpiresAt <= now).Select(entry => entry.Key).ToList())
        {
            _links.Remove(stale);
        }

        return _links.Count < MaxTracked;
    }
}
