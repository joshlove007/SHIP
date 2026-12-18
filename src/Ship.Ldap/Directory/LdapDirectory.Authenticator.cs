using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Profile;

namespace Ship.Ldap.Directory;

// Authenticators kept in an attribute on the user need proof that users can't write that attribute themselves (anyone with
// just their password could otherwise replace their second factor). The broker reads allowedAttributesEffective as the
// user through S4U; direct LDAP can't act as the user, so it can't check, and refuses the attribute storage altogether.
internal sealed partial class LdapDirectory : IAuthenticatorDirectory
{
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
