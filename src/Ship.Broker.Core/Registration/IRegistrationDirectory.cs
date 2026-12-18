using Ship.Core.Naming;

namespace Ship.Broker.Core.Registration;

/// <summary>
/// The directory calls self-registration needs. On a DC they run with the broker's own rights, because a registrant has
/// no account yet; the broker only ever creates plain users in the configured OU.
/// </summary>
public interface IRegistrationDirectory
{
    /// <summary>
    /// True when any account already uses the sAMAccountName, userPrincipalName or mail address, or an object with the same
    /// common name exists in <paramref name="container"/>.
    /// </summary>
    Task<bool> IsNameTakenAsync(GeneratedAccountNames names, string container, CancellationToken cancellationToken);

    /// <summary>Creates the user, disabled and without a password. False when the name was taken in the meantime.</summary>
    Task<bool> CreateDisabledUserAsync(NewDirectoryUser user, CancellationToken cancellationToken);

    Task<InitialPasswordOutcome> SetInitialPasswordAsync(string distinguishedName, string password, CancellationToken cancellationToken);

    /// <summary>Turns the account on (a normal, enabled user account).</summary>
    Task EnableAsync(string distinguishedName, CancellationToken cancellationToken);

    /// <summary>Removes an account this broker just created, after a later step failed.</summary>
    Task DeleteAsync(string distinguishedName, CancellationToken cancellationToken);
}
