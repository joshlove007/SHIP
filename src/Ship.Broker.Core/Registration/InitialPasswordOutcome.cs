namespace Ship.Broker.Core.Registration;

/// <summary>What happened when <see cref="IRegistrationDirectory.SetInitialPasswordAsync"/> set a new account's password.</summary>
public enum InitialPasswordOutcome
{
    Set,

    /// <summary>The domain's password policy refused it (length, complexity, contains the name).</summary>
    Rejected,
}
