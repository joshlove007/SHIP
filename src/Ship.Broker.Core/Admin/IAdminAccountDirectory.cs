namespace Ship.Broker.Core.Admin;

/// <summary>
/// The one part of a user's Account tab that isn't an attribute: "User cannot change password", which Active Directory keeps
/// as deny entries in the account's permissions (<see cref="ChangePasswordRights"/>). Both calls run as the admin (S4U), so
/// reading needs permission to read the account's permissions and changing needs permission to change them. Like
/// <see cref="IAdminObjectDirectory"/>, they're only called where <see cref="IAdminObjectDirectory.IsAvailable"/>.
/// </summary>
public interface IAdminAccountDirectory
{
    /// <summary>Whether the account's permissions keep it from changing its own password; null when the admin can't read them.</summary>
    Task<bool?> ReadCannotChangePasswordAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken);

    /// <summary>Denies (or allows again) Everyone and SELF the Change Password right on the account, exactly like ADUC.</summary>
    Task<AdminChangeOutcome> SetCannotChangePasswordAsync(DirectoryAccount admin, Guid user, bool cannotChange, CancellationToken cancellationToken);
}
