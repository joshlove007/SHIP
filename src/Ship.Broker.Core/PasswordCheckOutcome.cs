namespace Ship.Broker.Core;

/// <summary>What <see cref="IAccountDirectory.CheckPasswordAsync"/> found.</summary>
public enum PasswordCheckOutcome
{
    Invalid,
    Valid,
    ChangeRequired,
}
