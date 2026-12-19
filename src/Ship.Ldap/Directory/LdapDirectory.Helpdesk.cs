using Ship.Broker.Core;
using Ship.Broker.Core.Helpdesk;
using Ship.Core.Directory;
using Ship.Ldap.Client;

namespace Ship.Ldap.Directory;

// The helpdesk, in direct LDAP mode. There's no way to act as the helpdesk user, so searches read with the service account
// (Ship.Broker.Core only lets the helpdesk in here when Helpdesk:AllowDirectLdap is on), and changes go through the admin
// console's calls, which only touch accounts in DirectLdap:AdminOus.
internal sealed partial class LdapDirectory : IHelpdeskDirectory
{
    public bool ActsAsUser => false;

    public Task<HelpdeskSearchHits> SearchUsersAsync(DirectoryAccount helpdesk, HelpdeskSearch search, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var filter = await FilterAsync(session, search.LdapFilter, cancellationToken);
            var found = new List<HelpdeskFoundUser>();
            var scanned = 0;
            foreach (var searchBase in search.Bases)
            {
                if (found.Count >= search.SizeLimit)
                {
                    break;
                }

                if (!LdapDn.IsWithin(searchBase, BaseDn))
                {
                    continue;
                }

                // Hidden entries don't count towards the limit, so this reads up to what's left of the scan budget in one search.
                var budget = HelpdeskSearch.MaxScanned - scanned;
                IReadOnlyList<LdapEntry> entries;
                try
                {
                    entries = await session.SearchAsync(searchBase, LdapScope.Subtree, filter, AdminSummaryAttributes, budget, cancellationToken);
                }
                catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.NoSuchObject or LdapResultCodes.InvalidDnSyntax or LdapResultCodes.Referral)
                {
                    continue;
                }

                foreach (var entry in entries)
                {
                    if (found.Count >= search.SizeLimit)
                    {
                        break;
                    }

                    scanned++;
                    if (IsServiceAccount(entry))
                    {
                        continue;
                    }

                    var user = new HelpdeskFoundUser(ToAdminSummary(entry), entry.DistinguishedName);
                    if (search.Accepts(user))
                    {
                        found.Add(user);
                    }
                }

                if (found.Count < search.SizeLimit && entries.Count >= budget)
                {
                    return new HelpdeskSearchHits(found, StoppedEarly: true);
                }
            }

            return new HelpdeskSearchHits(found, StoppedEarly: false);
        }, cancellationToken);
}
