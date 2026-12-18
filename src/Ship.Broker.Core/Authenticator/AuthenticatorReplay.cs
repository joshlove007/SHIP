namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Makes each authenticator code work once: per account, the latest time step a code was accepted for. A code for that step
/// or an earlier one is refused, so a code someone watched being typed can't be used again, not even within its 90 seconds.
/// Shared by sign-in and recovery. Kept in memory; a broker restart forgets it, which reopens at most that window.
/// </summary>
public sealed class AuthenticatorReplay(TimeProvider timeProvider)
{
    internal const int MaxTracked = 100_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, long> _lastStep = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Records <paramref name="step"/> as used for the account; false when it (or a later one) already was.</summary>
    public bool TryUse(string sid, long step)
    {
        lock (_gate)
        {
            if (_lastStep.TryGetValue(sid, out var last) && step <= last)
            {
                return false;
            }

            if (!_lastStep.ContainsKey(sid) && _lastStep.Count >= MaxTracked)
            {
                // Steps older than the skew window can't be replayed anyway, so their entries can go.
                var oldest = Totp.StepAt(timeProvider.GetUtcNow()) - Totp.AllowedSkew;
                foreach (var stale in _lastStep.Where(pair => pair.Value < oldest).Select(pair => pair.Key).ToList())
                {
                    _lastStep.Remove(stale);
                }

                if (_lastStep.Count >= MaxTracked)
                {
                    return false;
                }
            }

            _lastStep[sid] = step;
            return true;
        }
    }
}
