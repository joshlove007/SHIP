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

    public Task<IReadOnlyList<PersonEntry>> SearchAsync(DirectoryAccount user, PeopleQuery query, CancellationToken cancellationToken) =>
        AsServiceAccount<IReadOnlyList<PersonEntry>>(async session =>
        {
            var filter = await FilterAsync(session, query.LdapFilter, cancellationToken);
            var found = new List<PersonEntry>();
            foreach (var searchBase in PeopleBases(query.SearchBases))
            {
                if (found.Count >= query.SizeLimit)
                {
                    break;
                }

                found.AddRange(await SearchPeopleAsync(session, user, searchBase, filter, query.Attributes, query.SizeLimit - found.Count, cancellationToken));
            }

            return found;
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

            var reportsFilter = await FilterAsync(session, PeopleDirectoryText.DirectReportsFilter(lookup.LdapFilter, entry.DistinguishedName), cancellationToken);
            var reports = new List<PersonEntry>();
            foreach (var searchBase in PeopleBases(lookup.SearchBases))
            {
                if (reports.Count >= PersonLookup.MaxDirectReports)
                {
                    break;
                }

                reports.AddRange(await SearchPeopleAsync(session, user, searchBase, reportsFilter, lookup.Attributes, PersonLookup.MaxDirectReports - reports.Count, cancellationToken, orgChart: true));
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

    private IReadOnlyList<string> PeopleBases(IReadOnlyList<string> searchBases) => searchBases.Count > 0 ? searchBases : [BaseDn];

    private string[] PersonAttributes(IReadOnlyList<string> attributes, bool withOrgChart) =>
        [.. IdentityAttributes, .. MapAll(attributes), .. withOrgChart ? ["manager"] : Array.Empty<string>()];

    /// <summary>The person with this id who matches <paramref name="filter"/> (already in this directory's schema), or null.</summary>
    private async Task<LdapEntry?> FindPersonAsync(ILdapSession session, Guid id, string filter, string[] attributes, CancellationToken cancellationToken) =>
        await FindOneAsync(session, $"(&{filter}{IdFilter(id)})", attributes, cancellationToken);

    /// <summary>A paged subtree search that stops after <paramref name="limit"/> entries. A base that's missing or unreadable gives nothing.</summary>
    private async Task<List<PersonEntry>> SearchPeopleAsync(
        ILdapSession session, DirectoryAccount user, string searchBase, string filter, IReadOnlyList<string> textAttributes, int limit, CancellationToken cancellationToken, bool orgChart = false)
    {
        try
        {
            var entries = await session.SearchAsync(searchBase, LdapScope.Subtree, filter, PersonAttributes(textAttributes, orgChart), limit, cancellationToken);
            return [.. entries.Where(entry => !IsServiceAccount(entry.DistinguishedName)).Take(limit).Select(entry => ToPersonEntry(entry, textAttributes))];
        }
        catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.NoSuchObject or LdapResultCodes.InvalidDnSyntax or LdapResultCodes.Referral)
        {
            LogPeopleBaseMissing(_logger, searchBase, user.SamAccountName, ex.ResultCode.ToString(System.Globalization.CultureInfo.InvariantCulture));
            return [];
        }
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
