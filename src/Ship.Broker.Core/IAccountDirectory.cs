using Ship.Channel;

namespace Ship.Broker.Core;

/// <summary>
/// The directory calls every feature relies on: finding accounts, checking and changing passwords, and reading a user's
/// own entry. On a domain controller this is Active Directory. Features that need more define their own interface in their
/// folder (for example <see cref="Registration.IRegistrationDirectory"/>).
/// </summary>
public interface IAccountDirectory
{
    /// <summary>Finds a user by sAMAccountName or userPrincipalName. Returns null unless exactly one person matches.</summary>
    Task<DirectoryAccount?> FindByLoginAsync(string login, CancellationToken cancellationToken);

    Task<DirectoryAccount?> FindBySidAsync(string sid, CancellationToken cancellationToken);

    /// <summary>The account with this objectGUID, or null when not found. Direct LDAP mode has no OIDC provider.</summary>
    Task<DirectoryAccount?> FindByObjectGuidAsync(Guid id, CancellationToken cancellationToken) => Task.FromResult<DirectoryAccount?>(null);

    Task<PasswordCheckOutcome> CheckPasswordAsync(DirectoryAccount account, string password, CancellationToken cancellationToken);

    /// <summary>Reads the account's own entry while acting as that user, so the directory's permissions apply.</summary>
    Task<UserProfile> ReadProfileAsUserAsync(DirectoryAccount account, CancellationToken cancellationToken);

    /// <summary>
    /// Changes a password the way a user does at Ctrl+Alt+Del: it needs the current one, and the domain's rules apply.
    /// <paramref name="beforeChange"/>, when given, runs once the current password is proven and before anything changes
    /// (on OpenLDAP inside the same bind, since every bind with an expired password uses up a grace login); when it says
    /// no, nothing changes and the answer is <see cref="PasswordChangeOutcome.Stopped"/>.
    /// </summary>
    Task<PasswordChangeOutcome> ChangePasswordAsync(
        DirectoryAccount account, string currentPassword, string newPassword, Func<CancellationToken, Task<bool>>? beforeChange, CancellationToken cancellationToken);

    Task<PasswordPolicy> GetPasswordPolicyAsync(CancellationToken cancellationToken);

    /// <summary>
    /// The account's first name and surname (givenName and sn), read with the broker's own rights, for the password rules
    /// that keep names out of a new password. A name that isn't set or can't be read is null.
    /// </summary>
    Task<PersonNames> ReadNamesAsync(DirectoryAccount account, CancellationToken cancellationToken);
}

/// <summary>A person's first name and surname, either of which may be missing.</summary>
public sealed record PersonNames(string? GivenName, string? Surname);
