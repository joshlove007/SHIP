using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Secrets being set up in My profile, until a code from the app confirms them: one per portal session and account, for
/// <see cref="Lifetime"/>, in memory only. Starting again replaces it. Each setup remembers what was stored when it began,
/// so confirming it replaces only that (never an authenticator saved meanwhile from another browser).
/// </summary>
public sealed class PendingSetups(TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);
    internal const int MaxTracked = 10_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Setup> _setups = new(StringComparer.Ordinal);
    private long _generation;

    /// <summary>
    /// A confirmation's own copy of a setup: wipe it when done. <see cref="Replaces"/> is the fingerprint of what was stored
    /// when the setup began (null: nothing), see <see cref="Authenticators.FingerprintAsync"/>.
    /// </summary>
    public sealed class Lease(byte[] secret, long generation, string? replaces)
    {
        public byte[] Secret { get; } = secret;

        public long Generation { get; } = generation;

        public string? Replaces { get; } = replaces;

        public void Wipe() => CryptographicOperations.ZeroMemory(Secret);
    }

    private sealed record Setup(byte[] Secret, DateTimeOffset ExpiresAt, long Generation, string Sid, string? Replaces);

    /// <param name="replaces">The fingerprint of what's stored now, which confirming this setup may replace.</param>
    /// <returns>The new secret and when it expires, or null when the table is full of live setups.</returns>
    public (byte[] Secret, DateTimeOffset ExpiresAt)? Begin(string portalSessionId, string sid, string? replaces)
    {
        var now = timeProvider.GetUtcNow();
        var key = Key(portalSessionId, sid);
        var secret = Authenticators.NewSecret();
        lock (_gate)
        {
            if (!_setups.ContainsKey(key) && _setups.Count >= MaxTracked)
            {
                foreach (var stale in _setups.Where(pair => pair.Value.ExpiresAt <= now).Select(pair => pair.Key).ToList())
                {
                    Wipe(stale);
                }

                if (_setups.Count >= MaxTracked)
                {
                    return null;
                }
            }

            Wipe(key);
            var setup = new Setup(secret, now + Lifetime, ++_generation, sid, replaces);
            _setups[key] = setup;
            return ([.. secret], setup.ExpiresAt);
        }
    }

    /// <summary>A copy of the current setup, which nothing else can change or wipe while it's being confirmed.</summary>
    public Lease? Find(string portalSessionId, string sid)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            return _setups.TryGetValue(Key(portalSessionId, sid), out var setup) && setup.ExpiresAt > now
                ? new Lease([.. setup.Secret], setup.Generation, setup.Replaces)
                : null;
        }
    }

    /// <summary>Ends the setup <paramref name="lease"/> came from, unless it was started again meanwhile.</summary>
    public void Remove(string portalSessionId, string sid, Lease lease)
    {
        ArgumentNullException.ThrowIfNull(lease);
        var key = Key(portalSessionId, sid);
        lock (_gate)
        {
            if (_setups.TryGetValue(key, out var setup) && setup.Generation == lease.Generation)
            {
                Wipe(key);
            }
        }
    }

    /// <summary>Ends every setup for the account, in any browser: what they'd replace has changed.</summary>
    public void RemoveAll(string sid)
    {
        lock (_gate)
        {
            foreach (var key in _setups.Where(pair => string.Equals(pair.Value.Sid, sid, StringComparison.OrdinalIgnoreCase)).Select(pair => pair.Key).ToList())
            {
                Wipe(key);
            }
        }
    }

    private void Wipe(string key)
    {
        if (_setups.Remove(key, out var setup))
        {
            CryptographicOperations.ZeroMemory(setup.Secret);
        }
    }

    private static string Key(string portalSessionId, string sid) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId))) + "|" + sid.ToUpperInvariant();
}