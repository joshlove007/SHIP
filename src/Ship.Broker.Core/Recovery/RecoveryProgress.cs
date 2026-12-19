using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// What a browser session has proven so far for one account during recovery (the emailed code, security answers, a code
/// from the authenticator app), so a profile that needs more than one can be completed in steps. Kept in memory per portal
/// session and account, for <see cref="Lifetime"/>; restarting the broker starts everyone over.
/// </summary>
public sealed class RecoveryProgress(TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);
    internal const int MaxTracked = 100_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, State> _states = new(StringComparer.Ordinal);

    /// <param name="UsedPwmAnswers">The security answers that were checked are in PWM's format.</param>
    /// <param name="CorrectAnswers">How many security answers were checked right (the most at once), so a profile that needs more can tell.</param>
    /// <param name="Authenticator">A code from the account's authenticator app (or one of its recovery codes) was checked right.</param>
    /// <param name="Push">A code sent to the account's push channel was checked right.</param>
    public sealed record State(bool Email, bool Questions, bool UsedPwmAnswers, DateTimeOffset ExpiresAt, int CorrectAnswers = 0, bool Authenticator = false, bool Push = false);

    public State Get(string portalSessionId, string sid)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            return _states.TryGetValue(Key(portalSessionId, sid), out var state) && state.ExpiresAt > now ? state : new State(false, false, false, now + Lifetime);
        }
    }

    /// <summary>Adds what was just proven, and keeps the progress for at least <paramref name="keepUntil"/> (or <see cref="Lifetime"/>).</summary>
    public State Record(
        string portalSessionId, string sid, bool email = false, bool questions = false, bool usedPwmAnswers = false, DateTimeOffset? keepUntil = null,
        int correctAnswers = 0, bool authenticator = false, bool push = false)
    {
        var now = timeProvider.GetUtcNow();
        var key = Key(portalSessionId, sid);
        lock (_gate)
        {
            var current = _states.TryGetValue(key, out var existing) && existing.ExpiresAt > now ? existing : new State(false, false, false, now + Lifetime);
            var expires = keepUntil is { } until && until > current.ExpiresAt ? until : current.ExpiresAt;
            var state = new State(
                current.Email || email, current.Questions || questions, current.UsedPwmAnswers || usedPwmAnswers, expires,
                Math.Max(current.CorrectAnswers, correctAnswers), current.Authenticator || authenticator, current.Push || push);
            if (_states.ContainsKey(key) || _states.Count < MaxTracked || Prune(now))
            {
                _states[key] = state;
            }

            return state;
        }
    }

    public void Clear(string portalSessionId, string sid)
    {
        lock (_gate)
        {
            _states.Remove(Key(portalSessionId, sid));
        }
    }

    private static string Key(string portalSessionId, string sid) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId))) + "|" + sid.ToUpperInvariant();

    /// <returns>True if room was made.</returns>
    private bool Prune(DateTimeOffset now)
    {
        foreach (var stale in _states.Where(pair => pair.Value.ExpiresAt <= now).Select(pair => pair.Key).ToList())
        {
            _states.Remove(stale);
        }

        return _states.Count < MaxTracked;
    }
}
