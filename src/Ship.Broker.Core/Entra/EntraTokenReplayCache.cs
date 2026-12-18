using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Entra;

/// <summary>
/// Remembers ID tokens that were already used to sign in, until they expire, so the same token can't open a second
/// session. Only tokens that passed every other check are recorded, so the table can't be filled with made-up ones; if it's
/// full of live entries anyway, new sign-ins are refused (fail closed).
/// </summary>
public sealed class EntraTokenReplayCache(TimeProvider timeProvider)
{
    internal const int MaxTracked = 100_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, DateTimeOffset> _used = new(StringComparer.Ordinal);

    /// <summary>Records <paramref name="token"/> as used until <paramref name="expires"/>; false if it already was.</summary>
    public bool TryUse(string token, DateTimeOffset expires)
    {
        ArgumentNullException.ThrowIfNull(token);
        var key = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (_used.TryGetValue(key, out var until) && until > now)
            {
                return false;
            }

            if (_used.Count >= MaxTracked)
            {
                foreach (var stale in _used.Where(entry => entry.Value <= now).Select(entry => entry.Key).ToList())
                {
                    _used.Remove(stale);
                }

                if (_used.Count >= MaxTracked)
                {
                    return false;
                }
            }

            _used[key] = expires;
            return true;
        }
    }
}
