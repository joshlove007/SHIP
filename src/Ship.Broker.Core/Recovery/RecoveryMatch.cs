namespace Ship.Broker.Core.Recovery;

/// <summary>The recovery profile that applies to an account, or why none does (<see cref="RecoveryEligibility.Match"/>).</summary>
public sealed record RecoveryMatch(RecoveryProfile? Profile, string? Refusal)
{
    /// <summary>
    /// Refused only because something it depends on couldn't be read (the account's groups, a profile's group): with it, the
    /// account might have been allowed. Still a refusal for that account, but not proof that it can't use recovery.
    /// </summary>
    public bool Undecided { get; init; }

    public static RecoveryMatch Refused(string reason) => new(null, reason);

    public static RecoveryMatch Unknown(string reason) => new(null, reason) { Undecided = true };
}
