using Ship.Broker.Core.Passwords;

namespace Ship.Broker.Core.Recovery;

/// <summary>Recovery's own attempt budget per account, separate from sign-in so one can't be used to lock the other.</summary>
public sealed class RecoveryThrottle(TimeProvider timeProvider)
{
    private readonly SignInThrottle _attempts = new(timeProvider);

    public bool TryReserveAttempt(string sid) => _attempts.TryReserveAttempt(sid);

    public void Reset(string sid) => _attempts.Reset(sid);
}
