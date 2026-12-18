namespace Ship.Broker.Core.Registration;

/// <summary>
/// Caps how many accounts the broker creates per hour, for all registrants together. The portal limits each client too;
/// this is the backstop for when the portal itself is the problem.
/// </summary>
public sealed class RegistrationThrottle(TimeProvider timeProvider)
{
    public static readonly TimeSpan Window = TimeSpan.FromHours(1);

    /// <summary>
    /// Accounts the broker may create per hour for each one <c>MaxPerHour</c> allows, counting the ones it deletes again
    /// because the domain refused the password. That keeps a misbehaving portal from making it create and delete user
    /// objects without limit, while a few rejected passwords don't close registration for everyone.
    /// </summary>
    public const int AttemptsPerAllowedAccount = 5;

    private readonly Lock _gate = new();
    private readonly Queue<DateTimeOffset> _recent = new();
    private readonly Queue<DateTimeOffset> _attempts = new();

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
            Expire(_recent, now);
            Expire(_attempts, now);
            return _recent.Count < maxPerWindow && _attempts.Count < (long)maxPerWindow * AttemptsPerAllowedAccount;
        }
    }

    /// <summary>Counts one account the broker created in AD, whether or not it is kept.</summary>
    public void RecordAttempt()
    {
        lock (_gate)
        {
            _attempts.Enqueue(timeProvider.GetUtcNow());
        }
    }

    /// <summary>Counts one registration that finished with a usable account.</summary>
    public void Record()
    {
        lock (_gate)
        {
            _recent.Enqueue(timeProvider.GetUtcNow());
        }
    }

    private static void Expire(Queue<DateTimeOffset> queue, DateTimeOffset now)
    {
        while (queue.TryPeek(out var oldest) && oldest + Window <= now)
        {
            queue.Dequeue();
        }
    }
}
