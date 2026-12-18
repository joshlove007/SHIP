namespace Ship.Broker.Core.Recovery;

/// <summary>The recovery profile that applies to an account, or why none does (<see cref="RecoveryEligibility.Match"/>).</summary>
public sealed record RecoveryMatch(RecoveryProfile? Profile, string? Refusal)
{
    public static RecoveryMatch Refused(string reason) => new(null, reason);
}
