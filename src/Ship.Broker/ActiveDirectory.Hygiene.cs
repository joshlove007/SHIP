using System.DirectoryServices.Protocols;
using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Hygiene;

namespace Ship.Broker;

// Scheduled stale account cleanup. These run as the broker: nobody is signed in to act as. Ship.Broker.Core narrows what they
// may do (the OUs to act in, the disabled flag or a move into one OU, never protected or excluded accounts) and checks every
// object again right before changing it; this file only runs the searches and the two changes it asks for, and never deletes.
internal sealed partial class ActiveDirectory : ICleanupDirectory
{
    public Task<AdminEntryPage> SearchAsync(IReadOnlyList<string> baseDns, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            var found = new List<AdminEntry>();
            var more = false;
            IReadOnlyList<string> bases = baseDns.Count == 0 ? [_baseDn.Value] : baseDns;
            for (var i = 0; i < bases.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var page = SearchEntries(connection, bases[i], ldapFilter, SearchScope.Subtree, [.. attributes], maxEntries - found.Count);
                found.AddRange(page.Entries);
                if (page.More || found.Count >= maxEntries)
                {
                    // OUs not searched yet may hold more: the scan is incomplete either way.
                    more = page.More || i < bases.Count - 1;
                    break;
                }
            }

            return new AdminEntryPage(found, more);
        }), cancellationToken);

    public Task<AdminEntry?> ReadAsync(Guid id, IReadOnlyList<string> attributes, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            var request = new SearchRequest(GuidDn(id), "(objectClass=*)", SearchScope.Base, Requested(attributes));
            request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
            try
            {
                var response = (SearchResponse)connection.SendRequest(request);
                return response.Entries.Count == 1 ? ToAdminEntry(connection, response.Entries[0], AdminObjects.MaxValues, followRanges: true) : null;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral)
            {
                return null;
            }
        }), cancellationToken);

    public Task<AdminChangeOutcome> DisableAsync(Guid id, long expectedUserAccountControl, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            // Removing the exact value read and adding the new one in one modify: if anything changed it meanwhile, AD refuses.
            var old = expectedUserAccountControl.ToString(CultureInfo.InvariantCulture);
            var updated = (expectedUserAccountControl | 0x2).ToString(CultureInfo.InvariantCulture);
            var request = new ModifyRequest(GuidDn(id));
            request.Modifications.Add(new DirectoryAttributeModification { Name = "userAccountControl", Operation = DirectoryAttributeOperation.Delete });
            request.Modifications[0].Add(old);
            request.Modifications.Add(new DirectoryAttributeModification { Name = "userAccountControl", Operation = DirectoryAttributeOperation.Add });
            request.Modifications[1].Add(updated);
            return CleanupChange(connection, request);
        }), cancellationToken);

    public Task<AdminChangeOutcome> MoveAsync(Guid id, string newRdn, string newParentDn, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection => CleanupChange(connection, new ModifyDNRequest(GuidDn(id), newParentDn, newRdn) { DeleteOldRdn = true })), cancellationToken);

    private static AdminChangeOutcome CleanupChange(LdapConnection connection, DirectoryRequest request)
    {
        try
        {
            connection.SendRequest(request);
            return AdminChangeOutcome.Done;
        }
        catch (DirectoryOperationException ex)
        {
            return ex.Response?.ResultCode switch
            {
                ResultCode.NoSuchAttribute or ResultCode.AttributeOrValueExists => AdminChangeOutcome.Conflict,
                ResultCode.NoSuchObject => AdminChangeOutcome.NotFound,
                ResultCode.EntryAlreadyExists => AdminChangeOutcome.NameTaken,
                ResultCode.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                ResultCode.ConstraintViolation or ResultCode.UnwillingToPerform => AdminChangeOutcome.ValueRejected,
                _ => AdminChangeOutcome.Failed,
            };
        }
    }
}
