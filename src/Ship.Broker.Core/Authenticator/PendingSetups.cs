using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Secrets being set up in My profile, until a code from the app confirms them: one per portal session and account, for
/// <see cref="Lifetime"/>, in memory only. Starting again replaces it.
/// </summary>
public sealed class PendingSetups(TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);
    internal const int MaxTracked = 10_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, (byte[] Secret, DateTimeOffset ExpiresAt)> _setups = new(StringComparer.Ordinal);

    /// <returns>The new secret and when it expires, or null when the table is full of live setups.</returns>
    public (byte[] Secret, DateTimeOffset ExpiresAt)? Begin(string portalSessionId, string sid)
    {
        var now = timeProvider.GetUtcNow();
        var key = Key(portalSessionId, sid);
        var setup = (Authenticators.NewSecret(), now + Lifetime);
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
            _setups[key] = setup;
        }

        return setup;
    }

    public byte[]? Find(string portalSessionId, string sid)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            return _setups.TryGetValue(Key(portalSessionId, sid), out var setup) && setup.ExpiresAt > now ? setup.Secret : null;
        }
    }

    public void Remove(string portalSessionId, string sid)
    {
        lock (_gate)
        {
            Wipe(Key(portalSessionId, sid));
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
