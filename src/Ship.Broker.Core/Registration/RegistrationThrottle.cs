namespace Ship.Broker.Core.Registration;

/// <summary>
/// Caps how many accounts the broker creates per hour, for all registrants together. The portal limits each client too;
/// this is the backstop for when the portal itself is the problem.
/// </summary>
public sealed class RegistrationThrottle(TimeProvider timeProvider)
{
    public static readonly TimeSpan Window = TimeSpan.FromHours(1);

    private readonly Lock _gate = new();
    private readonly Queue<DateTimeOffset> _recent = new();

    /// <summary>Counts one registration, or returns false when <paramref name="maxPerWindow"/> were already made this hour.</summary>
    public bool TryReserve(int maxPerWindow)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            while (_recent.TryPeek(out var oldest) && oldest + Window <= now)
            {
                _recent.Dequeue();
            }

            if (_recent.Count >= maxPerWindow)
            {
                return false;
            }

            _recent.Enqueue(now);
            return true;
        }
    }
}
