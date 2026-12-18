using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core;

/// <summary>A freshly issued code. Only the mail to the account's owner may contain <see cref="Code"/>.</summary>
public sealed record IssuedCode(string Code, DateTimeOffset ExpiresAt)
{
    public override string ToString() => $"{nameof(IssuedCode)} {{ ExpiresAt = {ExpiresAt:O} }}";
}

public enum CodeCheck
{
    /// <summary>The code was right. It is used up now.</summary>
    Accepted,

    /// <summary>Wrong code, no active code, expired, or out of tries. Callers answer all of these the same way.</summary>
    Rejected,
}

/// <summary>
/// Issues and checks short numeric codes that prove someone can read a mailbox, for any purpose (password recovery,
/// email verification, ...). Codes are kept per purpose and account, only as keyed hashes, and only in memory, so a
/// broker restart simply makes people ask for a new code.
/// </summary>
/// <remarks>
/// One code is active per purpose and account; asking again replaces it, but not within <see cref="ResendCooldown"/>.
/// A code works once, for <see cref="Lifetime"/>, and allows <see cref="MaxTries"/> wrong guesses before it is dropped.
/// </remarks>
public sealed class OneTimeCodeService(TimeProvider timeProvider)
{
    public const int CodeLength = 8;
    public const int MaxTries = 5;
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan ResendCooldown = TimeSpan.FromSeconds(60);
    internal const int MaxTracked = 100_000;

    private static readonly int CodeSpace = (int)Math.Pow(10, CodeLength);

    // Hashes are keyed with a secret that only lives in this process, so a memory dump of the table alone can't be
    // turned back into codes by trying all 10^8 values.
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly Lock _gate = new();
    private readonly Dictionary<(string Purpose, string Sid), Entry> _codes = [];

    /// <summary>Creates a new code, replacing any earlier one. Null while the previous code is younger than <see cref="ResendCooldown"/>.</summary>
    public IssuedCode? Issue(string purpose, string accountSid)
    {
        ArgumentException.ThrowIfNullOrEmpty(purpose);
        ArgumentException.ThrowIfNullOrEmpty(accountSid);
        var now = timeProvider.GetUtcNow();
        var key = (purpose, accountSid.ToUpperInvariant());
        lock (_gate)
        {
            if (_codes.TryGetValue(key, out var existing) && existing.IssuedAt + ResendCooldown > now && existing.ExpiresAt > now)
            {
                return null;
            }

            if (!_codes.ContainsKey(key) && _codes.Count >= MaxTracked && !PruneExpired(now))
            {
                return null;
            }

            var code = RandomNumberGenerator.GetInt32(CodeSpace).ToString(new string('0', CodeLength), CultureInfo.InvariantCulture);
            var expires = now + Lifetime;
            _codes[key] = new Entry(Hash(key, code), now, expires, MaxTries);
            return new IssuedCode(code, expires);
        }
    }

    /// <summary>Checks <paramref name="code"/>; spaces and dashes are ignored, so "1234 5678" works too.</summary>
    public CodeCheck Verify(string purpose, string accountSid, string? code)
    {
        ArgumentException.ThrowIfNullOrEmpty(purpose);
        ArgumentException.ThrowIfNullOrEmpty(accountSid);
        var now = timeProvider.GetUtcNow();
        var key = (purpose, accountSid.ToUpperInvariant());
        var normalized = Normalize(code);
        lock (_gate)
        {
            if (!_codes.TryGetValue(key, out var entry))
            {
                return CodeCheck.Rejected;
            }

            if (entry.ExpiresAt <= now)
            {
                _codes.Remove(key);
                return CodeCheck.Rejected;
            }

            // Always compare a hash of the same length, so a malformed code takes the same path as a wrong one.
            var matches = CryptographicOperations.FixedTimeEquals(Hash(key, normalized ?? string.Empty), entry.Hash) && normalized is not null;
            if (matches)
            {
                _codes.Remove(key);
                return CodeCheck.Accepted;
            }

            if (entry.TriesLeft <= 1)
            {
                _codes.Remove(key);
            }
            else
            {
                _codes[key] = entry with { TriesLeft = entry.TriesLeft - 1 };
            }

            return CodeCheck.Rejected;
        }
    }

    /// <summary>Drops the active code, for example when the account turns out not to be eligible any more.</summary>
    public void Revoke(string purpose, string accountSid)
    {
        lock (_gate)
        {
            _codes.Remove((purpose, accountSid.ToUpperInvariant()));
        }
    }

    internal static string? Normalize(string? code)
    {
        if (code is null || code.Length > 32)
        {
            return null;
        }

        var builder = new StringBuilder(CodeLength);
        foreach (var c in code)
        {
            if (c is >= '0' and <= '9')
            {
                builder.Append(c);
            }
            else if (c is not (' ' or '-'))
            {
                return null;
            }
        }

        return builder.Length == CodeLength ? builder.ToString() : null;
    }

    private byte[] Hash((string Purpose, string Sid) key, string code) =>
        HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes($"{key.Purpose}\n{key.Sid}\n{code}"));

    /// <returns>True if room was made.</returns>
    private bool PruneExpired(DateTimeOffset now)
    {
        foreach (var stale in _codes.Where(entry => entry.Value.ExpiresAt <= now).Select(entry => entry.Key).ToList())
        {
            _codes.Remove(stale);
        }

        return _codes.Count < MaxTracked;
    }

    private sealed record Entry(byte[] Hash, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, int TriesLeft);
}
