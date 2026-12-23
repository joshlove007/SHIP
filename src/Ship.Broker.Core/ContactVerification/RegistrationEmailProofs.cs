using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>
/// Proofs that a registrant's browser session read a code sent to an address, so the account can be created with that
/// recovery email later (after fixing a rejected password, for example) without another code. Each proof is HMAC-signed
/// with a key only the broker holds (derived from the ticket key for this one purpose), names the address and the portal
/// session, expires after <see cref="Lifetime"/>, and creates one account at most: used proofs are listed until they expire
/// (<see cref="UsedTokenList"/>, <c>registration-proofs-used.bin</c>), also across a broker restart. When the host keeps that
/// list in memory only, the key also mixes in a value that changes at every start, so a restart ends them all.
/// </summary>
public sealed class RegistrationEmailProofs
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);
    public const string UsedListFileName = "registration-proofs-used.bin";
    private const string Prefix = "e1";
    private const int MaxProofLength = 256;

    private readonly ITicketKey _key;
    private readonly byte[] _purpose;
    private readonly TimeProvider _timeProvider;
    private readonly UsedTokenList _used;

    public RegistrationEmailProofs(ITicketKey key, TimeProvider timeProvider, UsedTokenStorage storage, ILogger<UsedTokenList> logger)
    {
        _key = key ?? throw new ArgumentNullException(nameof(key));
        _timeProvider = timeProvider;
        _used = new UsedTokenList(storage, UsedListFileName, "registration email proof", timeProvider, logger);
        // A list kept in memory only goes with a restart, so then a proof must not outlive the process either.
        _purpose = _used.IsDurable
            ? [.. "SHIP registration email proof v1"u8]
            : [.. "SHIP registration email proof v1"u8, .. RandomNumberGenerator.GetBytes(32)];
    }

    public (string Proof, DateTimeOffset ExpiresAt) Issue(string portalSessionId, string email)
    {
        ArgumentException.ThrowIfNullOrEmpty(portalSessionId);
        ArgumentException.ThrowIfNullOrEmpty(email);
        _used.EnsureExists();
        var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        var seconds = (_timeProvider.GetUtcNow() + Lifetime).ToUnixTimeSeconds();
        var body = $"{Prefix}.{id}.{seconds.ToString(CultureInfo.InvariantCulture)}";
        return ($"{body}.{Base64Url.EncodeToString(Sign(_key.Keys.Current.Span, body, portalSessionId, email))}", DateTimeOffset.FromUnixTimeSeconds(seconds));
    }

    /// <summary>
    /// Checks the proof against the session and address and reserves it, so a second registration with the same proof is
    /// refused while this one runs. Call <see cref="Spend"/> once the account exists, or <see cref="Release"/> when it wasn't created.
    /// </summary>
    public RegistrationEmailGrant? Claim(string? proof, string? portalSessionId, string? email)
    {
        if (string.IsNullOrEmpty(proof) || proof.Length > MaxProofLength || string.IsNullOrEmpty(portalSessionId) || string.IsNullOrEmpty(email))
        {
            return null;
        }

        var parts = proof.Split('.');
        if (parts is not [Prefix, { Length: 22 } id, { Length: > 0 and <= 12 } exp, { Length: 43 } signature] ||
            !exp.All(char.IsAsciiDigit) || !long.TryParse(exp, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
        {
            return null;
        }

        try
        {
            var given = Base64Url.DecodeFromChars(signature);
            if (!_key.Keys.Verifying.Any(key => CryptographicOperations.FixedTimeEquals(given, Sign(key.Span, $"{Prefix}.{id}.{exp}", portalSessionId, email))))
            {
                return null;
            }
        }
        catch (FormatException)
        {
            return null;
        }

        var now = _timeProvider.GetUtcNow();
        var expires = DateTimeOffset.FromUnixTimeSeconds(Math.Min(seconds, DateTimeOffset.MaxValue.ToUnixTimeSeconds()));
        if (expires <= now)
        {
            return null;
        }

        // Proofs don't carry their issue time; it's their expiry less their lifetime.
        return _used.TryClaim(id, expires - Lifetime, expires) ? new RegistrationEmailGrant(id, expires) : null;
    }

    public void Spend(RegistrationEmailGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        _used.Spend(grant.ProofId);
    }

    public void Release(RegistrationEmailGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        _used.Release(grant.ProofId);
    }

    // The session and the address are hashed into the signature, so the proof itself names neither. A separate key per
    // purpose, derived from the ticket key.
    private byte[] Sign(ReadOnlySpan<byte> ticketKey, string body, string portalSessionId, string email)
    {
        var session = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId)));
        var address = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(email)));
        return HMACSHA256.HashData(HMACSHA256.HashData(ticketKey, _purpose), Encoding.UTF8.GetBytes($"{body}\n{session}\n{address}"));
    }
}
