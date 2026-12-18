namespace Ship.Broker.Core.Recovery;

/// <summary>What happened when <see cref="IRecoveryDirectory.ResetPasswordAsync"/> set a new password.</summary>
public enum PasswordResetOutcome
{
    Reset,

    /// <summary>The domain didn't accept the password (length, complexity, history).</summary>
    Rejected,
}
