using Ship.Broker.Core;
using Ship.Broker.Core.AdminLockout;

namespace Ship.Ldap.Directory;

// Sign-ins across domain controllers and the lockout source finder need the broker on a DC (its Security log, and the admin's
// own Windows logon to decide who may read it). The broker core refuses them in direct LDAP mode (event 7104) before any is called.
internal sealed partial class LdapDirectory : ISignInActivityDirectory
{
    public Task<DomainControllerList?> ListDomainControllersAsync(CancellationToken cancellationToken) => throw SignInActivityUnavailable();

    public Task<IReadOnlyDictionary<string, string>?> ReadSignInAttributesAsync(
        DomainController domainController, Guid user, IReadOnlyList<string> attributes, CancellationToken cancellationToken) => throw SignInActivityUnavailable();

    public Task<SecurityLogAccess> SecurityLogAccessAsync(DirectoryAccount admin, CancellationToken cancellationToken) => throw SignInActivityUnavailable();

    public Task<SecurityLogRead> ReadSecurityLogAsync(
        DirectoryAccount admin, DomainController domainController, string query, int maxEvents, TimeSpan timeLimit, CancellationToken cancellationToken) =>
        throw SignInActivityUnavailable();

    private static NotSupportedException SignInActivityUnavailable() =>
        new("Sign-ins across domain controllers and lockout searches need the broker; direct LDAP mode can't act as the admin.");
}
