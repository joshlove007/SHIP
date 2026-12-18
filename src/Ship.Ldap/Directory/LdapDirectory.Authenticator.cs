using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Profile;

namespace Ship.Ldap.Directory;

// Authenticators kept in an attribute on the user need proof that users can't write that attribute themselves (anyone with
// just their password could otherwise replace their second factor). The broker reads allowedAttributesEffective as the
// user through S4U; direct LDAP can't act as the user, and the service account's own answer says nothing about the user's
// rights, so it can't check. It refuses the attribute storage altogether (DirectLdapSettingsCheck stops it being chosen)
// and keeps authenticators in SHIP's own encrypted files instead (LdapAuthenticatorFiles).
internal sealed partial class LdapDirectory : IAuthenticatorDirectory
{
    /// <summary>
    /// Whether <paramref name="admin"/> may make <paramref name="action"/> to <paramref name="account"/>'s data kept in SHIP's
    /// own files (an authenticator, security answers): like the console's other changes, only for accounts in
    /// DirectLdap:AdminOus. Logged when not.
    /// </summary>
    internal bool MayAdminChange(DirectoryAccount admin, DirectoryAccount account, string action)
    {
        if (MayChange(account.DistinguishedName))
        {
            return true;
        }

        LogOutsideAdminOus(_logger, admin.SamAccountName, action, account.SamAccountName);
        return false;
    }

    public Task<IReadOnlyList<string>> ReadAuthenticatorAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken) =>
        throw AttributeStorageUnavailable(attribute);

    public Task<DirectoryWriteOutcome> WriteAuthenticatorAsync(
        DirectoryAccount account, string attribute, string? value, DirectoryAccount actingAs, WriteAs writeAs, CancellationToken cancellationToken) =>
        throw AttributeStorageUnavailable(attribute);

    public Task<bool> CanWriteOwnAuthenticatorAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken) =>
        throw AttributeStorageUnavailable(attribute);

    private static InvalidOperationException AttributeStorageUnavailable(string attribute) =>
        new($"Direct LDAP mode can't keep authenticators in {attribute}: without acting as the user it can't check that users can't write that attribute themselves.");
}
