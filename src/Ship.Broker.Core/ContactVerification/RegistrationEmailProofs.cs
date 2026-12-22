using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>
/// Proofs that a registrant's browser session read a code sent to an address, so the account can be created with that
/// recovery email later (after fixing a rejected password, for example) without another code. Each proof is HMAC-signed
/// with a key only the broker holds (derived from the ticket key for this one purpose, and a value that changes at every
/// start, since used proofs are only remembered in memory), names the address and the portal session, expires after
/// <see cref="Lifetime"/>, and creates one account at most.
/// </summary>
public sealed class RegistrationEmailProofs
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);
    private const string Prefix = "e1";
    private const int MaxProofLength = 256;
    internal const int MaxTracked = 100_000;

    private readonly ITicketKey _key;
    // Changes at every start: which proofs were used is only remembered in memory, so a proof must not outlive it.
    private readonly byte[] _purpose = [.. "SHIP registration email proof v1"u8, .. RandomNumberGenerator.GetBytes(32)];
    private readonly TimeProvider _timeProvider;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, (DateTimeOffset ExpiresAt, bool Spent)> _claimed = new(StringComparer.Ordinal);

    public RegistrationEmailProofs(ITicketKey key, TimeProvider timeProvider)
    {
        _key = key ?? throw new ArgumentNullException(nameof(key));
        _timeProvider = timeProvider;
    }

    public (string Proof, DateTimeOffset ExpiresAt) Issue(string portalSessionId, string email)
    {
        ArgumentException.ThrowIfNullOrEmpty(portalSessionId);
        ArgumentException.ThrowIfNullOrEmpty(email);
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

        lock (_gate)
        {
            if (_claimed.ContainsKey(id) || (_claimed.Count >= MaxTracked && !PruneExpired(now)))
            {
                return null;
            }

            _claimed[id] = (expires, false);
            return new RegistrationEmailGrant(id, expires);
        }
    }

    public void Spend(RegistrationEmailGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        lock (_gate)
        {
            _claimed[grant.ProofId] = (grant.ExpiresAt, true);
        }
    }

    public void Release(RegistrationEmailGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        lock (_gate)
        {
            if (_claimed.TryGetValue(grant.ProofId, out var entry) && !entry.Spent)
            {
                _claimed.Remove(grant.ProofId);
            }
        }
    }

    // The session and the address are hashed into the signature, so the proof itself names neither. A separate key per
    // purpose, derived from the ticket key.
    private byte[] Sign(ReadOnlySpan<byte> ticketKey, string body, string portalSessionId, string email)
    {
        var session = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId)));
        var address = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(email)));
        return HMACSHA256.HashData(HMACSHA256.HashData(ticketKey, _purpose), Encoding.UTF8.GetBytes($"{body}\n{session}\n{address}"));
    }

    /// <returns>True if room was made.</returns>
    private bool PruneExpired(DateTimeOffset now)
    {
        foreach (var stale in _claimed.Where(entry => entry.Value.ExpiresAt <= now).Select(entry => entry.Key).ToList())
        {
            _claimed.Remove(stale);
        }

        return _claimed.Count < MaxTracked;
    }
}
