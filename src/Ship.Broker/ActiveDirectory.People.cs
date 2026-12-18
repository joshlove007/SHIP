using System.DirectoryServices.Protocols;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.People;

namespace Ship.Broker;

// People search. Every read runs as the signed-in user (S4U), never as the broker, so AD's own read permissions decide who
// and what each person sees. Filters and attribute lists come from Ship.Broker.Core, built from the policy's allow-lists;
// people are named by objectGUID (<GUID=...>), and the only DNs used are the policy's and those AD itself returned.
internal sealed partial class ActiveDirectory : IPeopleDirectory
{
    private const int PeoplePageSize = 250;

    private static readonly string[] PersonIdentityAttributes = ["objectGUID", "userAccountControl"];

    public Task<string?> FindGroupAsync(DirectoryAccount user, string group, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(user, connection =>
        {
            var request = PeopleDirectoryText.LooksLikeDn(group)
                ? new SearchRequest(group, "(objectCategory=group)", SearchScope.Base, "objectGUID")
                : new SearchRequest(_baseDn.Value, $"(&(objectCategory=group)(sAMAccountName={LdapFilter.Escape(group)}))", SearchScope.Subtree, "objectGUID");
            try
            {
                var response = (SearchResponse)connection.SendRequest(request);
                return response.Entries.Count == 1 ? response.Entries[0].DistinguishedName : null;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.InvalidDNSyntax or ResultCode.Referral)
            {
                return null;
            }
        }), cancellationToken);

    public Task<IReadOnlyList<int>?> FindPrimaryGroupIdsAsync(DirectoryAccount user, string groupDn, CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyList<int>?>(() => AsUser(user, connection =>
        {
            // The group and every group nested in it, by objectSid: an account whose primaryGroupID is one of their RIDs is a
            // member, though AD leaves the primary group out of memberOf. Only groups of the user's own domain can be primary.
            var escaped = LdapFilter.Escape(groupDn);
            var request = new SearchRequest(
                _baseDn.Value, $"(&(objectCategory=group)(|(distinguishedName={escaped})(memberOf:1.2.840.113556.1.4.1941:={escaped})))", SearchScope.Subtree, "objectSid");
            var paging = new PageResultRequestControl(PeoplePageSize);
            request.Controls.Add(paging);
            var domain = new SecurityIdentifier(user.Sid).AccountDomainSid;
            var ids = new List<int>();
            var groups = 0;
            try
            {
                while (true)
                {
                    var response = (SearchResponse)connection.SendRequest(request);
                    foreach (SearchResultEntry entry in response.Entries)
                    {
                        if (++groups > PeopleDirectoryText.MaxPrimaryGroups || Bytes(entry, "objectSid") is not { } bytes)
                        {
                            return null;
                        }

                        var sid = new SecurityIdentifier(bytes, 0);
                        if (domain is not null && sid.AccountDomainSid == domain && int.TryParse(sid.Value[(sid.Value.LastIndexOf('-') + 1)..], out var rid))
                        {
                            ids.Add(rid);
                        }
                    }

                    var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
                    if (cookie is not { Length: > 0 })
                    {
                        return ids;
                    }

                    paging.Cookie = cookie;
                }
            }
            catch (DirectoryOperationException)
            {
                // Can't tell who is in the group through their primary group, so the caller refuses.
                return null;
            }
        }), cancellationToken);

    public Task<PeopleSearchHits> SearchAsync(DirectoryAccount user, PeopleQuery query, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(user, connection =>
        {
            var attributes = (string[])[.. PersonIdentityAttributes, .. query.Attributes];
            var found = new List<PersonEntry>();
            var seen = new HashSet<Guid>();
            var scanned = 0;
            foreach (var searchBase in PeopleBases(query.SearchBases))
            {
                if (found.Count >= query.SizeLimit)
                {
                    break;
                }

                // Overlapping search bases can return someone twice; only the first counts.
                var (people, count, stoppedEarly) = SearchPeople(
                    connection, user, searchBase, query.LdapFilter, attributes, query.Attributes, query.SizeLimit - found.Count,
                    person => query.Accepts(person) && seen.Add(person.Id), PeopleQuery.MaxScanned - scanned);
                found.AddRange(people);
                scanned += count;
                if (stoppedEarly)
                {
                    return new PeopleSearchHits(found, StoppedEarly: true);
                }
            }

            return new PeopleSearchHits(found, StoppedEarly: false);
        }), cancellationToken);

    public Task<PersonRecord?> GetAsync(DirectoryAccount user, PersonLookup lookup, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(user, connection =>
        {
            var attributes = (string[])[.. PersonIdentityAttributes, .. lookup.Attributes, .. lookup.WithOrgChart ? ["manager"] : Array.Empty<string>()];
            if (ReadPerson(connection, GuidDn(lookup.Id), lookup.LdapFilter, attributes) is not { } entry)
            {
                return null;
            }

            var person = ToPersonEntry(entry, lookup.Attributes);
            if (!lookup.WithOrgChart)
            {
                return new PersonRecord(person, [], []);
            }

            // Up the manager chain while the next manager matches the filter and the user can read them.
            var managers = new List<PersonEntry>();
            var seen = new HashSet<Guid> { person.Id };
            var current = entry;
            while (managers.Count < PersonLookup.MaxManagers && Text(current, "manager") is { } managerDn &&
                   ReadPerson(connection, managerDn, lookup.LdapFilter, attributes) is { } managerEntry)
            {
                var manager = ToPersonEntry(managerEntry, lookup.Attributes);
                if (!seen.Add(manager.Id))
                {
                    break;
                }

                managers.Add(manager);
                current = managerEntry;
            }

            // Only visible reports, each once, count towards the limit (overlapping bases can return someone twice).
            var reportsFilter = PeopleDirectoryText.DirectReportsFilter(lookup.LdapFilter, entry.DistinguishedName);
            var reports = new List<PersonEntry>();
            var reportIds = new HashSet<Guid> { person.Id };
            var scanned = 0;
            foreach (var searchBase in PeopleBases(lookup.SearchBases))
            {
                if (reports.Count >= PersonLookup.MaxDirectReports)
                {
                    break;
                }

                var (found, count, stoppedEarly) = SearchPeople(
                    connection, user, searchBase, reportsFilter, attributes, lookup.Attributes, PersonLookup.MaxDirectReports - reports.Count,
                    report => (lookup.AcceptsReport?.Invoke(report) ?? true) && reportIds.Add(report.Id), PeopleQuery.MaxScanned - scanned);
                reports.AddRange(found);
                scanned += count;
                if (stoppedEarly)
                {
                    break;
                }
            }

            return new PersonRecord(person, managers, reports);
        }), cancellationToken);

    public Task<PersonPhotoData?> GetPhotoAsync(DirectoryAccount user, PersonLookup lookup, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(user, connection =>
            ReadPerson(connection, GuidDn(lookup.Id), lookup.LdapFilter, [.. PersonIdentityAttributes, "thumbnailPhoto", "jpegPhoto"]) is { } entry
                ? new PersonPhotoData(ToPersonEntry(entry, []), Bytes(entry, "thumbnailPhoto"), Bytes(entry, "jpegPhoto"))
                : null), cancellationToken);

    private IReadOnlyList<string> PeopleBases(IReadOnlyList<string> searchBases) => searchBases.Count > 0 ? searchBases : [_baseDn.Value];

    /// <summary>
    /// A paged subtree search that stops after <paramref name="limit"/> entries that <paramref name="accept"/> lets through,
    /// or after looking at <paramref name="maxScanned"/> entries (then StoppedEarly). A base that's missing or unreadable
    /// gives nothing.
    /// </summary>
    private (List<PersonEntry> Found, int Scanned, bool StoppedEarly) SearchPeople(
        LdapConnection connection, DirectoryAccount user, string searchBase, string filter, string[] attributes, IReadOnlyList<string> textAttributes, int limit,
        Func<PersonEntry, bool>? accept = null, int maxScanned = int.MaxValue)
    {
        var request = new SearchRequest(searchBase, filter, SearchScope.Subtree, attributes);
        var paging = new PageResultRequestControl(accept is null ? Math.Clamp(limit, 1, PeoplePageSize) : PeoplePageSize);
        request.Controls.Add(paging);
        var found = new List<PersonEntry>();
        var scanned = 0;
        try
        {
            while (found.Count < limit)
            {
                var response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    if (found.Count >= limit)
                    {
                        break;
                    }

                    if (scanned >= maxScanned)
                    {
                        return (found, scanned, true);
                    }

                    scanned++;
                    var person = ToPersonEntry(entry, textAttributes);
                    if (accept?.Invoke(person) != false)
                    {
                        found.Add(person);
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
            LogPeopleBaseMissing(_logger, searchBase, user.SamAccountName, ex.Response.ResultCode.ToString());
        }

        return (found, scanned, false);
    }

    /// <summary>The one object at <paramref name="dn"/> that matches <paramref name="filter"/>, or null.</summary>
    private static SearchResultEntry? ReadPerson(LdapConnection connection, string dn, string filter, string[] attributes)
    {
        try
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(dn, filter, SearchScope.Base, attributes));
            return response.Entries.Count == 1 ? response.Entries[0] : null;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.InvalidDNSyntax or ResultCode.Referral)
        {
            return null;
        }
    }

    private static PersonEntry ToPersonEntry(SearchResultEntry entry, IReadOnlyList<string> textAttributes)
    {
        var values = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in textAttributes)
        {
            if (Texts(entry, name) is { Length: > 0 } texts)
            {
                values[name] = texts;
            }
        }

        return new PersonEntry(
            new Guid(Bytes(entry, "objectGUID") ?? throw new InvalidOperationException("Person has no objectGUID.")),
            entry.DistinguishedName,
            UserAccountControl(entry) is { } flags && (flags & AccountDisabled) == 0,
            values);
    }

    [LoggerMessage(EventId = 9005, Level = LogLevel.Warning, Message = "The People search base '{Base}' from the broker policy wasn't found, or {Account} can't read it: {Result}.")]
    private static partial void LogPeopleBaseMissing(ILogger logger, string @base, string account, string result);
}
