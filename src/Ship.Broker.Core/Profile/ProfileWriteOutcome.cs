namespace Ship.Broker.Core.Profile;

/// <summary>What <see cref="ProfileWriter.WriteAsync"/> achieved.</summary>
public enum ProfileWriteOutcome
{
    Written,
    Denied,
    Refused,
}
