using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.People;

namespace Ship.Tests.Broker;

// People search: a small organization with a manager chain, a disabled account and a service account. Like AD, it applies
// the parts of the filter it understands (disabled accounts, excluded groups) unless told not to, and it sends back every
// attribute it has, so the broker's allow-list is what keeps the extras in.
internal sealed partial class FakeDirectory : IPeopleDirectory
{
    public const string StaffOu = "OU=Staff,DC=example,DC=test";
    public const string ServiceAccountsOu = "OU=Service Accounts,DC=example,DC=test";
    public const string ServiceAccountsGroup = "Service Accounts";
    public const string ServiceAccountsGroupDn = "CN=Service Accounts,OU=Groups,DC=example,DC=test";
    public const string DomainUsersGroupDn = "CN=Domain Users,CN=Users,DC=example,DC=test";

    /// <summary>The RID of Domain Users, everyone's primary group here (which AD leaves out of memberOf).</summary>
    public const int DomainUsersRid = 513;

    public static readonly PersonEntry Ada = Person(101, "Ada Byron", "ada.byron", "Chief Executive", "Leadership", StaffOu, manager: null);

    public static readonly PersonEntry Grace = Person(102, "Grace Hopper", "grace.hopper", "Director of Engineering", "Engineering", StaffOu, manager: Ada);

    /// <summary>The signed-in user (<see cref="Jordan"/>) as a person, in CN=Users rather than the staff OU.</summary>
    public static readonly PersonEntry JordanPerson = Person(103, "Jordan Langley", "jordan.langley", "IT Manager", "IT", "CN=Users,DC=example,DC=test", manager: Grace);

    public static readonly PersonEntry Alan = Person(104, "Alan Turing", "alan.turing", "Engineer", "IT", StaffOu, manager: JordanPerson);

    public static readonly PersonEntry Katherine = Person(105, "Katherine Johnson", "katherine.johnson", "Engineer", "IT", StaffOu, manager: JordanPerson);

    public static readonly PersonEntry Retired = Person(106, "Rita Retired", "rita.retired", "Engineer", "IT", StaffOu, manager: JordanPerson, enabled: false);

    public static readonly PersonEntry BackupService = Person(107, "Backup Service", "svc.backup", null, null, ServiceAccountsOu, manager: null, groups: [ServiceAccountsGroupDn]);

    private readonly List<PersonEntry> _people = [Ada, Grace, JordanPerson, Alan, Katherine, Retired, BackupService];

    public IReadOnlyList<PersonEntry> People => _people;

    /// <summary>Photos by person: (thumbnailPhoto, jpegPhoto).</summary>
    public Dictionary<Guid, (byte[]? Thumbnail, byte[]? Photo)> PeoplePhotos { get; } = [];

    /// <summary>Every people call: "operation detail by user-sam".</summary>
    public List<string> PeopleCalls { get; } = [];

    public PeopleQuery? LastPeopleQuery { get; private set; }

    public PersonLookup? LastPersonLookup { get; private set; }

    /// <summary>Behave like a directory that ignores the filter, to show the broker checks what comes back too.</summary>
    public bool IgnorePeopleFilter { get; set; }

    public void AddPerson(PersonEntry person) => _people.Add(person);

    /// <summary>The primaryGroupID values that put an account in each group (the group's own and its nested groups'); a group missing here can't be worked out.</summary>
    public Dictionary<string, int[]> PrimaryGroupIds { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        [ServiceAccountsGroupDn] = [],
        [DomainUsersGroupDn] = [DomainUsersRid],
    };

    public Task<string?> FindGroupAsync(DirectoryAccount user, string group, CancellationToken cancellationToken)
    {
        PeopleCalls.Add($"group {group} by {user.SamAccountName}");
        return Task.FromResult<string?>(
            string.Equals(group, ServiceAccountsGroup, StringComparison.OrdinalIgnoreCase) || string.Equals(group, ServiceAccountsGroupDn, StringComparison.OrdinalIgnoreCase)
                ? ServiceAccountsGroupDn
                : string.Equals(group, "Domain Users", StringComparison.OrdinalIgnoreCase) || string.Equals(group, DomainUsersGroupDn, StringComparison.OrdinalIgnoreCase)
                    ? DomainUsersGroupDn
                    : null);
    }

    public Task<IReadOnlyList<int>?> FindPrimaryGroupIdsAsync(DirectoryAccount user, string groupDn, CancellationToken cancellationToken)
    {
        PeopleCalls.Add($"primary groups of {groupDn} by {user.SamAccountName}");
        return Task.FromResult<IReadOnlyList<int>?>(PrimaryGroupIds.TryGetValue(groupDn, out var ids) ? ids : null);
    }

    /// <summary>Awaited before a search runs, so a test can hold one search back while others finish.</summary>
    public Func<PeopleQuery, Task>? BeforePeopleSearch { get; set; }

    public async Task<PeopleSearchHits> SearchAsync(DirectoryAccount user, PeopleQuery query, CancellationToken cancellationToken)
    {
        if (BeforePeopleSearch is { } wait)
        {
            await wait(query);
        }

        return Search(user, query);
    }

    private PeopleSearchHits Search(DirectoryAccount user, PeopleQuery query)
    {
        LastPeopleQuery = query;
        PeopleCalls.Add($"search by {user.SamAccountName}");
        var matches = _people
            .Where(person => InBases(person, query.SearchBases) && Matches(person, query.LdapFilter))
            .Where(person => query.Words.All(word => query.SearchAttributes.Any(attribute => ValuesOf(person, attribute).Any(value => value.Contains(word, StringComparison.OrdinalIgnoreCase)))));
        // Like ActiveDirectory: only accepted people, each once, count towards the limit.
        var seen = new HashSet<Guid>();
        var found = new List<PersonEntry>();
        var scanned = 0;
        foreach (var person in matches)
        {
            if (found.Count >= query.SizeLimit)
            {
                break;
            }

            if (scanned++ >= PeopleQuery.MaxScanned)
            {
                return new PeopleSearchHits(found, StoppedEarly: true);
            }

            if (query.Accepts(person) && seen.Add(person.Id))
            {
                found.Add(person);
            }
        }

        return new PeopleSearchHits(found, StoppedEarly: false);
    }

    /// <summary>Awaited before a person is looked up, so a test can hold one lookup back while another finishes.</summary>
    public Func<Guid, Task>? BeforePersonLookup { get; set; }

    public async Task<PersonRecord?> GetAsync(DirectoryAccount user, PersonLookup lookup, CancellationToken cancellationToken)
    {
        if (BeforePersonLookup is { } wait)
        {
            await wait(lookup.Id);
        }

        return await GetNowAsync(user, lookup);
    }

    private Task<PersonRecord?> GetNowAsync(DirectoryAccount user, PersonLookup lookup)
    {
        LastPersonLookup = lookup;
        PeopleCalls.Add($"get {lookup.Id} by {user.SamAccountName}");
        if (Find(lookup.Id, lookup.LdapFilter) is not { } person)
        {
            return Task.FromResult<PersonRecord?>(null);
        }

        var managers = new List<PersonEntry>();
        var current = person;
        while (managers.Count < PersonLookup.MaxManagers && ValuesOf(current, "manager") is [var managerDn, ..] &&
               _people.FirstOrDefault(entry => entry.DistinguishedName == managerDn) is { } manager && Matches(manager, lookup.LdapFilter))
        {
            managers.Add(manager);
            current = manager;
        }

        // Like ActiveDirectory: only accepted reports, each once, count towards the limit.
        var reports = _people
            .Where(entry => ValuesOf(entry, "manager").Contains(person.DistinguishedName) && InBases(entry, lookup.SearchBases) && Matches(entry, lookup.LdapFilter))
            .Where(entry => entry.Id != person.Id && (lookup.AcceptsReport?.Invoke(entry) ?? true))
            .DistinctBy(entry => entry.Id)
            .Take(PersonLookup.MaxDirectReports)
            .ToList();
        return Task.FromResult<PersonRecord?>(new PersonRecord(person, lookup.WithOrgChart ? managers : [], lookup.WithOrgChart ? reports : []));
    }

    public Task<PersonPhotoData?> GetPhotoAsync(DirectoryAccount user, PersonLookup lookup, CancellationToken cancellationToken)
    {
        PeopleCalls.Add($"photo {lookup.Id} by {user.SamAccountName}");
        return Task.FromResult(Find(lookup.Id, lookup.LdapFilter) is { } person
            ? new PersonPhotoData(person, PeoplePhotos.GetValueOrDefault(person.Id).Thumbnail, PeoplePhotos.GetValueOrDefault(person.Id).Photo)
            : null);
    }

    private PersonEntry? Find(Guid id, string filter) => _people.FirstOrDefault(person => person.Id == id && Matches(person, filter));

    private bool Matches(PersonEntry person, string filter) =>
        IgnorePeopleFilter ||
        ((person.Enabled || !filter.Contains(PeopleDirectoryText.NotDisabledFilter, StringComparison.Ordinal)) &&
         !ValuesOf(person, "memberOf").Any(group => filter.Contains($"(memberOf:1.2.840.113556.1.4.1941:={LdapFilter.Escape(group)})", StringComparison.Ordinal)) &&
         !ValuesOf(person, "primaryGroupID").Any(id => filter.Contains($"(!(primaryGroupID={id}))", StringComparison.Ordinal)));

    private bool InBases(PersonEntry person, IReadOnlyList<string> bases) =>
        IgnorePeopleFilter || bases.Count == 0 || bases.Any(searchBase => PeopleDirectoryText.IsWithin(person.DistinguishedName, searchBase));

    private static IReadOnlyList<string> ValuesOf(PersonEntry person, string attribute) =>
        person.Attributes.TryGetValue(attribute, out var values) ? values : [];

    private static PersonEntry Person(
        int number, string displayName, string sam, string? title, string? department, string container, PersonEntry? manager,
        bool enabled = true, string[]? groups = null)
    {
        var attributes = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["displayName"] = [displayName],
            ["name"] = [displayName],
            ["givenName"] = [displayName.Split(' ')[0]],
            ["sn"] = [displayName.Split(' ')[^1]],
            ["sAMAccountName"] = [sam],
            ["mail"] = [$"{sam}@example.test"],
            ["telephoneNumber"] = [$"+1 555 01{number % 100:D2}"],
            ["mobile"] = [$"+1 555 02{number % 100:D2}"],
            ["company"] = ["Example"],
            // Not on any list in the policy: these must never reach the portal.
            ["otherMailbox"] = [$"{sam}@personal.example"],
            ["description"] = ["Internal note"],
            ["memberOf"] = groups ?? ["CN=Staff,OU=Groups,DC=example,DC=test"],
            // Like AD: the primary group (Domain Users) is only here, never in memberOf.
            ["primaryGroupID"] = [DomainUsersRid.ToString(System.Globalization.CultureInfo.InvariantCulture)],
        };
        if (title is not null)
        {
            attributes["title"] = [title];
        }

        if (department is not null)
        {
            attributes["department"] = [department];
        }

        if (manager is not null)
        {
            attributes["manager"] = [manager.DistinguishedName];
        }

        return new PersonEntry(new Guid($"00000000-0000-0000-0001-{number:D12}"), $"CN={displayName},{container}", enabled, attributes);
    }
}
