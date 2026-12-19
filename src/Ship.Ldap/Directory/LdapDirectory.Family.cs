using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Family;

namespace Ship.Ldap.Directory;

// Family accounts need the broker on a DC (parents' changes run as the parent, which direct LDAP mode can't do): the broker
// core refuses every family request here before any of these is called. SearchAsync and ReadAsync are the cleanup ones.
internal sealed partial class LdapDirectory : IFamilyDirectory
{
    public bool FamilyAvailable => false;

    public Task<AdminChangeOutcome> SetDisabledAsync(Guid id, long expectedUserAccountControl, bool disabled, CancellationToken cancellationToken) =>
        throw new NotSupportedException("Family accounts need the broker; direct LDAP mode doesn't offer them.");
}
