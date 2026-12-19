using System.DirectoryServices.Protocols;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Helpdesk;

namespace Ship.Broker;

// The helpdesk. Searches run as the signed-in helpdesk user (S4U), only under the OUs the policy names and only in the
// domain's own naming context, so Active Directory's own permissions decide what each helpdesk user can see. Reading and
// changing one user uses the admin console's calls (as the helpdesk user), and protection checks use recovery's (as the broker).
internal sealed partial class ActiveDirectory : IHelpdeskDirectory
{
    private const int HelpdeskPageSize = 250;

    public bool ActsAsUser => true;

    public Task<HelpdeskSearchHits> SearchUsersAsync(DirectoryAccount helpdesk, HelpdeskSearch search, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(helpdesk, connection =>
        {
            var found = new List<HelpdeskFoundUser>();
            var scanned = 0;
            foreach (var searchBase in search.Bases)
            {
                if (!AdminDirectoryText.IsInDomainNamingContext(searchBase, _baseDn.Value))
                {
                    LogHelpdeskBaseSkipped(_logger, searchBase);
                    continue;
                }

                var request = new SearchRequest(searchBase, search.LdapFilter, SearchScope.Subtree, AdminSummaryAttributes);
                var paging = new PageResultRequestControl(HelpdeskPageSize);
                request.Controls.Add(paging);
                try
                {
                    while (found.Count < search.SizeLimit)
                    {
                        var response = (SearchResponse)connection.SendRequest(request);
                        foreach (SearchResultEntry entry in response.Entries)
                        {
                            if (found.Count >= search.SizeLimit)
                            {
                                break;
                            }

                            if (scanned >= HelpdeskSearch.MaxScanned)
                            {
                                return new HelpdeskSearchHits(found, StoppedEarly: true);
                            }

                            scanned++;
                            var user = new HelpdeskFoundUser(ToAdminSummary(entry), entry.DistinguishedName);
                            if (search.Accepts(user))
                            {
                                found.Add(user);
                            }
                        }

                        var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
                        if (cookie is not { Length: > 0 })
                        {
                            break;
                        }

                        paging.Cookie = cookie;
                    }
                }
                catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.InvalidDNSyntax or ResultCode.Referral)
                {
                    LogHelpdeskBaseSkipped(_logger, searchBase);
                }

                if (found.Count >= search.SizeLimit)
                {
                    break;
                }
            }

            return new HelpdeskSearchHits(found, StoppedEarly: false);
        }), cancellationToken);

    [LoggerMessage(EventId = 7579, Level = LogLevel.Warning, Message = "The helpdesk OU '{Ou}' wasn't searched: it isn't in the domain, doesn't exist or can't be read.")]
    private static partial void LogHelpdeskBaseSkipped(ILogger logger, string ou);
}
