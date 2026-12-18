using Microsoft.Extensions.Logging;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.People;
using Ship.Ldap.Client;

namespace Ship.Ldap.Directory;

// People search, read with the service account (there is no way to read as the signed-in user without a broker), so the
// People policy's search bases, exclusions and field allow-lists are what limits it. Filters come from Ship.Broker.Core,
// rewritten for OpenLDAP; people are named by objectGUID (entryUUID), and the only DNs used are the policy's and those
// the directory itself returned.
internal sealed partial class LdapDirectory : IPeopleDirectory
{
    public Task<string?> FindGroupAsync(DirectoryAccount user, string group, CancellationToken cancellationToken) =>
        AsServiceAccount(async session => (await FindGroupAsync(session, group, ["cn"], cancellationToken))?.DistinguishedName, cancellationToken);

    public Task<IReadOnlyList<int>?> FindPrimaryGroupIdsAsync(DirectoryAccount user, string groupDn, CancellationToken cancellationToken) =>
        AsServiceAccount<IReadOnlyList<int>?>(async session =>
        {
            // OpenLDAP has no primaryGroupID; its POSIX primary groups (gidNumber) are part of the members filter itself
            // (MembersInChainAsync), so nothing is added here.
            if (!_ad)
            {
                return [];
            }

            // The group and every group nested in it, by objectSid: an account whose primaryGroupID is one of their RIDs is a
            // member, though AD (and Samba) leave the primary group out of memberOf. Only groups of the account's own domain
            // can be primary.
            var escaped = LdapFilter.Escape(groupDn);
            var filter = $"(&(objectCategory=group)(|(distinguishedName={escaped})(memberOf:1.2.840.113556.1.4.1941:={escaped})))";
            IReadOnlyList<LdapEntry> groups;
            try
            {
                groups = await session.SearchAsync(BaseDn, LdapScope.Subtree, filter, ["objectSid"], PeopleDirectoryText.MaxPrimaryGroups + 1, cancellationToken);
            }
            catch (LdapResultException)
            {
                // Can't tell who is in the group through their primary group, so the caller refuses.
                return null;
            }

            if (groups.Count > PeopleDirectoryText.MaxPrimaryGroups)
            {
                return null;
            }

            var domain = DomainPart(user.Sid);
            var ids = new List<int>();
            foreach (var group in groups)
            {
                if (group.FirstBytes("objectSid") is not { } bytes || SidText.FromBytes(bytes) is not { } sid)
                {
                    return null;
                }

                if (domain is not null && string.Equals(DomainPart(sid), domain, StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(sid[(sid.LastIndexOf('-') + 1)..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var rid))
                {
                    ids.Add(rid);
                }
            }

            return ids;
        }, cancellationToken);

    public Task<PeopleSearchHits> SearchAsync(DirectoryAccount user, PeopleQuery query, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var filter = await FilterAsync(session, query.LdapFilter, cancellationToken);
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
                var (people, count, stoppedEarly) = await SearchPeopleAsync(
                    session, user, searchBase, filter, query.Attributes, query.SizeLimit - found.Count, cancellationToken,
                    accept: person => query.Accepts(person) && seen.Add(person.Id), maxScanned: PeopleQuery.MaxScanned - scanned);
                found.AddRange(people);
                scanned += count;
                if (stoppedEarly)
                {
                    return new PeopleSearchHits(found, StoppedEarly: true);
                }
            }

            return new PeopleSearchHits(found, StoppedEarly: false);
        }, cancellationToken);

    public Task<PersonRecord?> GetAsync(DirectoryAccount user, PersonLookup lookup, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var filter = await FilterAsync(session, lookup.LdapFilter, cancellationToken);
            var attributes = PersonAttributes(lookup.Attributes, lookup.WithOrgChart);
            if (await FindPersonAsync(session, lookup.Id, filter, attributes, cancellationToken) is not { } entry)
            {
                return null;
            }

            var person = ToPersonEntry(entry, lookup.Attributes);
            if (!lookup.WithOrgChart)
            {
                return new PersonRecord(person, [], []);
            }

            // Up the manager chain while the next manager matches the filter.
            var managers = new List<PersonEntry>();
            var seen = new HashSet<Guid> { person.Id };
            var current = entry;
            while (managers.Count < PersonLookup.MaxManagers && current.Text("manager") is { } managerDn &&
                   !IsServiceAccount(managerDn) &&
                   await ReadAsync(session, managerDn, filter, attributes, cancellationToken) is { } managerEntry)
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
            var reportsFilter = await FilterAsync(session, PeopleDirectoryText.DirectReportsFilter(lookup.LdapFilter, entry.DistinguishedName), cancellationToken);
            var reports = new List<PersonEntry>();
            var reportIds = new HashSet<Guid> { person.Id };
            var scanned = 0;
            foreach (var searchBase in PeopleBases(lookup.SearchBases))
            {
                if (reports.Count >= PersonLookup.MaxDirectReports)
                {
                    break;
                }

                var (found, count, stoppedEarly) = await SearchPeopleAsync(
                    session, user, searchBase, reportsFilter, lookup.Attributes, PersonLookup.MaxDirectReports - reports.Count, cancellationToken, orgChart: true,
                    accept: report => (lookup.AcceptsReport?.Invoke(report) ?? true) && reportIds.Add(report.Id), maxScanned: PeopleQuery.MaxScanned - scanned);
                reports.AddRange(found);
                scanned += count;
                if (stoppedEarly)
                {
                    break;
                }
            }

            return new PersonRecord(person, managers, reports);
        }, cancellationToken);

    public Task<PersonPhotoData?> GetPhotoAsync(DirectoryAccount user, PersonLookup lookup, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var filter = await FilterAsync(session, lookup.LdapFilter, cancellationToken);
            return await FindPersonAsync(session, lookup.Id, filter, [.. IdentityAttributes, "thumbnailPhoto", "jpegPhoto"], cancellationToken) is { } entry
                ? new PersonPhotoData(ToPersonEntry(entry, []), entry.FirstBytes("thumbnailPhoto"), entry.FirstBytes("jpegPhoto"))
                : null;
        }, cancellationToken);

    /// <summary>A SID's domain part (all but its last part), or null when it isn't a SID.</summary>
    private static string? DomainPart(string sid) => sid.LastIndexOf('-') is > 4 and var last ? sid[..last] : null;

    private IReadOnlyList<string> PeopleBases(IReadOnlyList<string> searchBases) => searchBases.Count > 0 ? searchBases : [BaseDn];

    private string[] PersonAttributes(IReadOnlyList<string> attributes, bool withOrgChart) =>
        [.. IdentityAttributes, .. MapAll(attributes), .. withOrgChart ? ["manager"] : Array.Empty<string>()];

    /// <summary>The person with this id who matches <paramref name="filter"/> (already in this directory's schema), or null.</summary>
    private async Task<LdapEntry?> FindPersonAsync(ILdapSession session, Guid id, string filter, string[] attributes, CancellationToken cancellationToken) =>
        await FindOneAsync(session, $"(&{filter}{IdFilter(id)})", attributes, cancellationToken);

    /// <summary>
    /// A paged subtree search that stops after <paramref name="limit"/> entries that <paramref name="accept"/> lets through,
    /// or after looking at <paramref name="maxScanned"/> entries (then StoppedEarly). A base that's missing or unreadable
    /// gives nothing.
    /// </summary>
    private async Task<(List<PersonEntry> Found, int Scanned, bool StoppedEarly)> SearchPeopleAsync(
        ILdapSession session, DirectoryAccount user, string searchBase, string filter, IReadOnlyList<string> textAttributes, int limit, CancellationToken cancellationToken,
        bool orgChart = false, Func<PersonEntry, bool>? accept = null, int maxScanned = int.MaxValue)
    {
        var found = new List<PersonEntry>();
        if (limit <= 0 || maxScanned <= 0)
        {
            return (found, 0, maxScanned <= 0);
        }

        // Without a check of its own every entry counts, so the server can stop at the limit; with one, hidden entries don't
        // count, so it reads up to the scan budget (one search: the session can't continue a search it stopped).
        var sizeLimit = accept is null ? limit : Math.Min(maxScanned, PeopleQuery.MaxScanned);
        IReadOnlyList<LdapEntry> entries;
        try
        {
            entries = await session.SearchAsync(searchBase, LdapScope.Subtree, filter, PersonAttributes(textAttributes, orgChart), sizeLimit, cancellationToken);
        }
        catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.NoSuchObject or LdapResultCodes.InvalidDnSyntax or LdapResultCodes.Referral)
        {
            LogPeopleBaseMissing(_logger, searchBase, user.SamAccountName, ex.ResultCode.ToString(System.Globalization.CultureInfo.InvariantCulture));
            return (found, 0, false);
        }

        var scanned = 0;
        foreach (var entry in entries)
        {
            if (found.Count >= limit)
            {
                return (found, scanned, false);
            }

            scanned++;
            if (IsServiceAccount(entry))
            {
                continue;
            }

            var person = ToPersonEntry(entry, textAttributes);
            if (accept?.Invoke(person) != false)
            {
                found.Add(person);
            }
        }

        // Every entry the scan budget allowed was looked at without filling the limit: there may be more.
        return (found, scanned, accept is not null && found.Count < limit && entries.Count >= sizeLimit);
    }

    private PersonEntry ToPersonEntry(LdapEntry entry, IReadOnlyList<string> textAttributes)
    {
        var values = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in textAttributes)
        {
            if (Texts(entry, name) is { Length: > 0 } texts)
            {
                values[name] = texts;
            }
        }

        return new PersonEntry(ReadId(entry), entry.DistinguishedName, IsEnabled(entry), values);
    }

    [LoggerMessage(EventId = 9005, Level = LogLevel.Warning, Message = "The People search base '{Base}' from the policy wasn't found, or the service account can't read it (searching for {Account}): {Result}.")]
    private static partial void LogPeopleBaseMissing(ILogger logger, string @base, string account, string result);
}
