using System.DirectoryServices.Protocols;
using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Family;

namespace Ship.Broker;

// Family accounts. Kids are read with the broker's rights through the same searches scheduled cleanup uses (SearchAsync and
// ReadAsync in ActiveDirectory.Hygiene.cs serve both interfaces); parents' and admins' changes go through the admin console's
// calls as them (S4U). The one change made with the broker's rights is bedtime's disabled flag, which Ship.Broker.Core only
// asks for on accounts inside Family:KidOus that passed every check, read again right before.
internal sealed partial class ActiveDirectory : IFamilyDirectory
{
    public bool FamilyAvailable => true;

    public Task<AdminChangeOutcome> SetDisabledAsync(Guid id, long expectedUserAccountControl, bool disabled, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            // Removing the exact value read and adding the new one in one modify: if anything changed it meanwhile, AD refuses.
            var old = expectedUserAccountControl.ToString(CultureInfo.InvariantCulture);
            var updated = (disabled ? expectedUserAccountControl | 0x2 : expectedUserAccountControl & ~0x2L).ToString(CultureInfo.InvariantCulture);
            var request = new ModifyRequest(GuidDn(id));
            request.Modifications.Add(new DirectoryAttributeModification { Name = "userAccountControl", Operation = DirectoryAttributeOperation.Delete });
            request.Modifications[0].Add(old);
            request.Modifications.Add(new DirectoryAttributeModification { Name = "userAccountControl", Operation = DirectoryAttributeOperation.Add });
            request.Modifications[1].Add(updated);
            return CleanupChange(connection, request);
        }), cancellationToken);
}
