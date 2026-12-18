using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.OneTimeCodes;

/// <summary>
/// Issues and checks short numeric codes that prove someone can read a mailbox, for any purpose (password recovery,
/// email verification, ...). Codes are kept per purpose and account, only as keyed hashes, and only in memory, so a
/// broker restart simply makes people ask for a new code.
/// </summary>
/// <remarks>
/// One code is active per purpose and account; asking again replaces it, but not within <see cref="ResendCooldown"/>.
/// A code works once, for <see cref="Lifetime"/>, and allows <see cref="MaxTries"/> wrong guesses before it is dropped.
/// A code can also be bound to a value (for example the address it was sent to), and then only works together with it;
/// a code for a different value replaces it at once, since the cooldown is there for resends of the same code.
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
    private long _generation;

    /// <summary>
    /// Creates a new code, replacing any earlier one. Null while the previous code (for the same <paramref name="binding"/>)
    /// is younger than <see cref="ResendCooldown"/>.
    /// </summary>
    /// <param name="binding">A value the code only works with, such as the address it proves; <see cref="Verify"/> must pass the same one.</param>
    public IssuedCode? Issue(string purpose, string accountSid, string? binding = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(purpose);
        ArgumentException.ThrowIfNullOrEmpty(accountSid);
        var now = timeProvider.GetUtcNow();
        var key = (purpose, accountSid.ToUpperInvariant());
        lock (_gate)
        {
            if (CoolingDown(key, binding, now))
            {
                return null;
            }

            if (!_codes.ContainsKey(key) && _codes.Count >= MaxTracked && !PruneExpired(now))
            {
                return null;
            }

            var code = RandomNumberGenerator.GetInt32(CodeSpace).ToString(new string('0', CodeLength), CultureInfo.InvariantCulture);
            var expires = now + Lifetime;
            var generation = ++_generation;
            _codes[key] = new Entry(Hash(key, binding, code), BindingHash(binding), now, expires, MaxTries, generation);
            return new IssuedCode(code, expires, generation);
        }
    }

    /// <summary>
    /// True when <see cref="Issue"/> would refuse because a code for the same binding went out less than
    /// <see cref="ResendCooldown"/> ago. Lets callers check before they spend anything else (a send budget) on the request.
    /// </summary>
    public bool IsCoolingDown(string purpose, string accountSid, string? binding = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(purpose);
        ArgumentException.ThrowIfNullOrEmpty(accountSid);
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            return CoolingDown((purpose, accountSid.ToUpperInvariant()), binding, now);
        }
    }

    private bool CoolingDown((string Purpose, string Sid) key, string? binding, DateTimeOffset now) =>
        _codes.TryGetValue(key, out var existing) && existing.IssuedAt + ResendCooldown > now && existing.ExpiresAt > now &&
        CryptographicOperations.FixedTimeEquals(existing.Binding, BindingHash(binding));

    /// <summary>
    /// Checks <paramref name="code"/>; spaces and dashes are ignored, so "1234 5678" works too. A different
    /// <paramref name="binding"/> than the code was issued with counts as a wrong code.
    /// </summary>
    public CodeCheckOutcome Verify(string purpose, string accountSid, string? code, string? binding = null)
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
                return CodeCheckOutcome.Rejected;
            }

            if (entry.ExpiresAt <= now)
            {
                _codes.Remove(key);
                return CodeCheckOutcome.Rejected;
            }

            // Always compare a hash of the same length, so a malformed code takes the same path as a wrong one.
            var matches = CryptographicOperations.FixedTimeEquals(Hash(key, binding, normalized ?? string.Empty), entry.Hash) && normalized is not null;
            if (matches)
            {
                _codes.Remove(key);
                return CodeCheckOutcome.Accepted;
            }

            if (entry.TriesLeft <= 1)
            {
                _codes.Remove(key);
            }
            else
            {
                _codes[key] = entry with { TriesLeft = entry.TriesLeft - 1 };
            }

            return CodeCheckOutcome.Rejected;
        }
    }

    /// <summary>
    /// Drops <paramref name="issued"/> if it's still the active code, for example when sending it failed. A code issued since
    /// (a later request that may well have been delivered) stays.
    /// </summary>
    public void Revoke(string purpose, string accountSid, IssuedCode issued)
    {
        ArgumentNullException.ThrowIfNull(issued);
        var key = (purpose, accountSid.ToUpperInvariant());
        lock (_gate)
        {
            if (_codes.TryGetValue(key, out var entry) && entry.Generation == issued.Generation)
            {
                _codes.Remove(key);
            }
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

    // The code has a fixed length and comes before the binding, so no binding can be read as another code.
    private byte[] Hash((string Purpose, string Sid) key, string? binding, string code) =>
        HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes($"{key.Purpose}\n{key.Sid}\n{code}\n{binding}"));

    /// <returns>True if room was made.</returns>
    private bool PruneExpired(DateTimeOffset now)
    {
        foreach (var stale in _codes.Where(entry => entry.Value.ExpiresAt <= now).Select(entry => entry.Key).ToList())
        {
            _codes.Remove(stale);
        }

        return _codes.Count < MaxTracked;
    }

    // Only a keyed hash of the binding is kept, so the table holds no addresses.
    private byte[] BindingHash(string? binding) => HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes("binding\n" + binding));

    private sealed record Entry(byte[] Hash, byte[] Binding, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, int TriesLeft, long Generation);
}
