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

    /// <summary>
    /// False when <paramref name="maxPerWindow"/> accounts were already created this hour. Only accounts that were really
    /// created count (<see cref="Record"/>), so attempts the domain refuses don't close registration for everyone; callers
    /// check and record under one lock so concurrent requests can't go over the limit.
    /// </summary>
    public bool HasRoom(int maxPerWindow)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            while (_recent.TryPeek(out var oldest) && oldest + Window <= now)
            {
                _recent.Dequeue();
            }

            return _recent.Count < maxPerWindow;
        }
    }

    /// <summary>Counts one account the broker created.</summary>
    public void Record()
    {
        lock (_gate)
        {
            _recent.Enqueue(timeProvider.GetUtcNow());
        }
    }
}
