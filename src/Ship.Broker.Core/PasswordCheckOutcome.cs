namespace Ship.Broker.Core;

/// <summary>What <see cref="IAccountDirectory.CheckPasswordAsync"/> found.</summary>
public enum PasswordCheckOutcome
{
    Invalid,
    Valid,
    ChangeRequired,

    /// <summary>The password was right but has expired, and the directory won't let it be used to change it either.</summary>
    ExpiredNoChange,
}
