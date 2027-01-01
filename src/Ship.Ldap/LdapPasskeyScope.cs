using Ship.Broker.Core;
using Ship.Broker.Core.Passkeys;
using Ship.Ldap.Directory;

namespace Ship.Ldap;

/// <summary>In direct LDAP mode an admin removing someone else's passkeys is limited to DirectLdap:AdminOus, like the console's other changes.</summary>
internal sealed class LdapPasskeyScope(LdapDirectory directory) : IPasskeyAdminScope
{
    public bool MayRemove(DirectoryAccount admin, DirectoryAccount target) =>
        string.Equals(admin.Sid, target.Sid, StringComparison.OrdinalIgnoreCase) || directory.MayAdminChange(admin, target, "remove passkeys");
}
