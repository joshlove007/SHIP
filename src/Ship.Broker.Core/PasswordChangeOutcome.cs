namespace Ship.Broker.Core;

/// <summary>What happened when <see cref="IAccountDirectory.ChangePasswordAsync"/> changed a password.</summary>
public enum PasswordChangeOutcome
{
    Changed,
    WrongCurrentPassword,

    /// <summary>The current password was right but the new one breaks a rule (length, complexity, history, minimum age).</summary>
    Rejected,

    /// <summary>The account may not change its password (for example "user cannot change password").</summary>
    Denied,

    /// <summary>The current password was right but has expired past the point where it can still be used to change it.</summary>
    ExpiredNoChange,

    /// <summary>The current password was right, and the caller's check before the change (SHIP's password rules) stopped it.</summary>
    Stopped,
}
