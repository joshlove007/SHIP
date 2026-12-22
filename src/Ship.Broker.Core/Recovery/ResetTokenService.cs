using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// Issues the short-lived tokens that allow one password reset after a recovery code was verified. Like session tickets,
/// they are HMAC-signed with a key only the broker holds (derived from the ticket key for this one purpose, and a value that
/// changes at every start) and bound to the portal session that verified the code and to the account's SID. The broker
/// remembers spent tokens in memory until they expire, so each works once; a restart ends them all, since the list goes with it.
/// </summary>
public sealed class ResetTokenService
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);
    // r5 tokens carry the proofs: the emailed code, how many answers were right, the authenticator app and the push code.
    // Older tokens can't be checked against a profile that asks for a push code, so they're refused (they only live 10 minutes).
    private const string Prefix = "r5.";
    private const int MaxTokenLength = 2048;
    internal const int MaxTracked = 100_000;

    private readonly ITicketKey _key;
    // Changes at every start: which tokens were used is only remembered in memory, so a token must not outlive it.
    private readonly byte[] _purpose = [.. "SHIP recovery reset token v1"u8, .. RandomNumberGenerator.GetBytes(32)];
    private readonly TimeProvider _timeProvider;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, (DateTimeOffset ExpiresAt, bool Spent)> _claimed = new(StringComparer.Ordinal);

    public ResetTokenService(ITicketKey key, TimeProvider timeProvider)
    {
        _key = key ?? throw new ArgumentNullException(nameof(key));
        _timeProvider = timeProvider;
    }

    /// <param name="emailProven">The account proved it reads its recovery email (an emailed code).</param>
    /// <param name="correctAnswers">How many of its security answers the account got right (0: none were checked).</param>
    /// <param name="authenticatorProven">The account entered a right code from its authenticator app (or a recovery code).</param>
    /// <param name="pushProven">The account entered a right code sent to its push channel.</param>
    public (string Token, DateTimeOffset ExpiresAt) Issue(
        DirectoryAccount account, string portalSessionId, bool emailProven, int correctAnswers, bool authenticatorProven = false, bool pushProven = false)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentException.ThrowIfNullOrEmpty(portalSessionId);
        var now = _timeProvider.GetUtcNow();
        var wire = new Wire(
            account.Sid,
            Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)),
            now.ToUnixTimeSeconds(),
            (now + Lifetime).ToUnixTimeSeconds(),
            Base64Url.EncodeToString(HashSession(portalSessionId)),
            emailProven,
            Math.Max(0, correctAnswers),
            authenticatorProven,
            pushProven);
        var body = Prefix + Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(wire, ChannelProtocol.JsonOptions));
        return (body + "." + Base64Url.EncodeToString(Sign(_key.Keys.Current.Span, body)), DateTimeOffset.FromUnixTimeSeconds(wire.Exp));
    }

    /// <summary>
    /// Checks the token and reserves it, so a second request with the same token is refused while this one runs. Call
    /// <see cref="Spend"/> once the password was reset, or <see cref="Release"/> when the attempt failed in a way the user
    /// can fix (for example a password the domain didn't accept).
    /// </summary>
    public ResetGrant? Claim(string? token, string? portalSessionId)
    {
        if (Validate(token, portalSessionId) is not { } grant)
        {
            return null;
        }

        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (_claimed.ContainsKey(grant.TokenId))
            {
                return null;
            }

            if (_claimed.Count >= MaxTracked && !PruneExpired(now))
            {
                return null;
            }

            _claimed[grant.TokenId] = (grant.ExpiresAt, false);
            return grant;
        }
    }

    public void Spend(ResetGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        lock (_gate)
        {
            _claimed[grant.TokenId] = (grant.ExpiresAt, true);
        }
    }

    public void Release(ResetGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        lock (_gate)
        {
            if (_claimed.TryGetValue(grant.TokenId, out var entry) && !entry.Spent)
            {
                _claimed.Remove(grant.TokenId);
            }
        }
    }

    private ResetGrant? Validate(string? token, string? portalSessionId)
    {
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(portalSessionId) || token.Length > MaxTokenLength ||
            !token.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }

        var dot = token.LastIndexOf('.');
        if (dot <= Prefix.Length)
        {
            return null;
        }

        var body = token[..dot];
        Wire? wire;
        try
        {
            var signature = Base64Url.DecodeFromChars(token.AsSpan(dot + 1));
            if (!_key.Keys.Verifying.Any(key => CryptographicOperations.FixedTimeEquals(signature, Sign(key.Span, body))))
            {
                return null;
            }

            wire = JsonSerializer.Deserialize<Wire>(Base64Url.DecodeFromChars(body.AsSpan(Prefix.Length)), ChannelProtocol.JsonOptions);
            if (wire is null || string.IsNullOrEmpty(wire.Sid) || string.IsNullOrEmpty(wire.Jti) ||
                !CryptographicOperations.FixedTimeEquals(Base64Url.DecodeFromChars(wire.Psh), HashSession(portalSessionId)))
            {
                return null;
            }
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            return null;
        }

        var now = _timeProvider.GetUtcNow();
        var issued = DateTimeOffset.FromUnixTimeSeconds(wire.Iat);
        var expires = DateTimeOffset.FromUnixTimeSeconds(wire.Exp);
        return expires <= now || issued > now + ReplayGuard.AllowedClockSkew ? null : new ResetGrant(wire.Sid, wire.Jti, expires, wire.Email, Math.Max(0, wire.Correct), wire.Otp, wire.Push);
    }

    // A separate key per purpose, derived from the ticket key: a session ticket can never pass as a reset token, or the other way round.
    private byte[] Sign(ReadOnlySpan<byte> ticketKey, string body) =>
        HMACSHA256.HashData(HMACSHA256.HashData(ticketKey, _purpose), Encoding.UTF8.GetBytes(body));

    private static byte[] HashSession(string portalSessionId) => SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId));

    /// <returns>True if room was made.</returns>
    private bool PruneExpired(DateTimeOffset now)
    {
        foreach (var stale in _claimed.Where(entry => entry.Value.ExpiresAt <= now).Select(entry => entry.Key).ToList())
        {
            _claimed.Remove(stale);
        }

        return _claimed.Count < MaxTracked;
    }

    private sealed record Wire(string Sid, string Jti, long Iat, long Exp, string Psh, bool Email, int Correct, bool Otp, bool Push);
}
