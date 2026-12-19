namespace Ship.Broker.Core.Profile;

/// <summary>What <see cref="ProfileWriter.WriteAsync"/> achieved.</summary>
public enum ProfileWriteOutcome
{
    Written,
    Denied,
    Refused,

    /// <summary>The user's own attributes were written, then the broker's part failed: some changes are saved.</summary>
    PartlyWritten,
}

/// <summary>What <see cref="ProfileWriter.WriteAsync"/> achieved, and the attributes it saved (all, some or none of them).</summary>
public sealed record ProfileWriteResult(ProfileWriteOutcome Outcome, IReadOnlyList<string> Written);
