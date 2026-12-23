using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// Issues the short-lived tokens that allow one password reset after a recovery code was verified. Like session tickets,
/// they are HMAC-signed with a key only the broker holds (derived from the ticket key for this one purpose) and bound to the
/// portal session that verified the code and to the account's SID. Used tokens are listed until they expire
/// (<see cref="UsedTokenList"/>, <c>reset-tokens-used.bin</c>), so each works once, also across a broker restart. When the
/// host keeps that list in memory only, the key also mixes in a value that changes at every start, so a restart ends them all.
/// </summary>
public sealed class ResetTokenService
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);
    public const string UsedListFileName = "reset-tokens-used.bin";
    // r5 tokens carry the proofs: the emailed code, how many answers were right, the authenticator app and the push code.
    // Older tokens can't be checked against a profile that asks for a push code, so they're refused (they only live 10 minutes).
    private const string Prefix = "r5.";
    private const int MaxTokenLength = 2048;

    private readonly ITicketKey _key;
    private readonly byte[] _purpose;
    private readonly TimeProvider _timeProvider;
    private readonly UsedTokenList _used;

    public ResetTokenService(ITicketKey key, TimeProvider timeProvider, UsedTokenStorage storage, ILogger<UsedTokenList> logger)
    {
        _key = key ?? throw new ArgumentNullException(nameof(key));
        _timeProvider = timeProvider;
        _used = new UsedTokenList(storage, UsedListFileName, "reset token", timeProvider, logger);
        // A list kept in memory only goes with a restart, so then a token must not outlive the process either.
        _purpose = _used.IsDurable
            ? [.. "SHIP recovery reset token v1"u8]
            : [.. "SHIP recovery reset token v1"u8, .. RandomNumberGenerator.GetBytes(32)];
    }

    /// <param name="emailProven">The account proved it reads its recovery email (an emailed code).</param>
    /// <param name="correctAnswers">How many of its security answers the account got right (0: none were checked).</param>
    /// <param name="authenticatorProven">The account entered a right code from its authenticator app (or a recovery code).</param>
    /// <param name="pushProven">The account entered a right code sent to its push channel.</param>
    /// <param name="usedPwmAnswers">The security answers checked were in PWM's format.</param>
    public (string Token, DateTimeOffset ExpiresAt) Issue(
        DirectoryAccount account, string portalSessionId, bool emailProven, int correctAnswers, bool authenticatorProven = false, bool pushProven = false,
        bool usedPwmAnswers = false)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentException.ThrowIfNullOrEmpty(portalSessionId);
        _used.EnsureExists();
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
            pushProven,
            usedPwmAnswers);
        var body = Prefix + Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(wire, ChannelProtocol.JsonOptions));
        return (body + "." + Base64Url.EncodeToString(Sign(_key.Keys.Current.Span, body)), DateTimeOffset.FromUnixTimeSeconds(wire.Exp));
    }

    /// <summary>
    /// Checks the token and reserves it, so a second request with the same token is refused while this one runs. Call
    /// <see cref="Spend"/> once the password was reset, or <see cref="Release"/> when the attempt failed in a way the user
    /// can fix (for example a password the domain didn't accept).
    /// </summary>
    public ResetGrant? Claim(string? token, string? portalSessionId) =>
        Validate(token, portalSessionId) is ({ } grant, var issuedAt) && _used.TryClaim(grant.TokenId, issuedAt, grant.ExpiresAt) ? grant : null;

    public void Spend(ResetGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        _used.Spend(grant.TokenId);
    }

    public void Release(ResetGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        _used.Release(grant.TokenId);
    }

    private (ResetGrant? Grant, DateTimeOffset IssuedAt) Validate(string? token, string? portalSessionId)
    {
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(portalSessionId) || token.Length > MaxTokenLength ||
            !token.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return default;
        }

        var dot = token.LastIndexOf('.');
        if (dot <= Prefix.Length)
        {
            return default;
        }

        var body = token[..dot];
        Wire? wire;
        try
        {
            var signature = Base64Url.DecodeFromChars(token.AsSpan(dot + 1));
            if (!_key.Keys.Verifying.Any(key => CryptographicOperations.FixedTimeEquals(signature, Sign(key.Span, body))))
            {
                return default;
            }

            wire = JsonSerializer.Deserialize<Wire>(Base64Url.DecodeFromChars(body.AsSpan(Prefix.Length)), ChannelProtocol.JsonOptions);
            if (wire is null || string.IsNullOrEmpty(wire.Sid) || string.IsNullOrEmpty(wire.Jti) ||
                !CryptographicOperations.FixedTimeEquals(Base64Url.DecodeFromChars(wire.Psh), HashSession(portalSessionId)))
            {
                return default;
            }
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            return default;
        }

        var now = _timeProvider.GetUtcNow();
        var issued = DateTimeOffset.FromUnixTimeSeconds(wire.Iat);
        var expires = DateTimeOffset.FromUnixTimeSeconds(wire.Exp);
        return expires <= now || issued > now + ReplayGuard.AllowedClockSkew
            ? default
            : (new ResetGrant(wire.Sid, wire.Jti, expires, wire.Email, Math.Max(0, wire.Correct), wire.Otp, wire.Push, wire.Pwm), issued);
    }

    // A separate key per purpose, derived from the ticket key: a session ticket can never pass as a reset token, or the other way round.
    private byte[] Sign(ReadOnlySpan<byte> ticketKey, string body) =>
        HMACSHA256.HashData(HMACSHA256.HashData(ticketKey, _purpose), Encoding.UTF8.GetBytes(body));

    private static byte[] HashSession(string portalSessionId) => SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId));

    private sealed record Wire(string Sid, string Jti, long Iat, long Exp, string Psh, bool Email, int Correct, bool Otp, bool Push, bool Pwm = false);
}
