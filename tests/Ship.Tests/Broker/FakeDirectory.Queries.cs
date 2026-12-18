using System.Globalization;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Queries;
using Ship.Channel;
using Ship.Ldap.Filters;

namespace Ship.Tests.Broker;

// Queries and bulk actions: the filters the broker builds are parsed and run against the fake domain's objects (with
// Active Directory's bitwise and in-chain matching rules), so a malformed or wrong filter fails the tests; moves change DNs.
internal sealed partial class FakeDirectory : IQueryDirectory
{
    public List<QuerySearch> QuerySearches { get; } = [];

    /// <summary>When set, the next move returns this instead of being applied.</summary>
    public AdminChangeOutcome? NextMoveOutcome { get; set; }

    /// <summary>Something for each kind of built-in query to find, for clicking through the Queries page.</summary>
    public void AddQuerySamples(DateTimeOffset now)
    {
        static string FileTime(DateTimeOffset time) => time.UtcDateTime.ToFileTimeUtc().ToString(CultureInfo.InvariantCulture);
        Object(LockedBob.Summary.Id).Values["lockoutTime"] = [FileTime(now.AddMinutes(-12))];
        Object(Ann.Summary.Id).Values["msDS-UserPasswordExpiryTimeComputed"] = [FileTime(now.AddDays(6))];
        Object(WorkstationId).Values["operatingSystem"] = ["Windows 10 Pro"];
        AddQueryUser(1, "Former Contractor", "former.contractor", values: [("lastLogonTimestamp", FileTime(now.AddDays(-240)))]);
        AddQueryUser(2, "SQL Service", "svc.sql", userAccountControl: 0x10200, values: [("servicePrincipalName", "MSSQLSvc/sql01.example.test:1433")]);
        AddQueryUser(3, "Legacy App", "svc.legacy", userAccountControl: 0x400200);
        AddQueryUser(4, "Never Used", "never.used", values: [("whenCreated", "20260101120000.0Z")]);
        AddQueryUser(5, "Left Company", "left.company", userAccountControl: 0x202);
    }

    /// <summary>Adds a user to the fake domain's objects, for queries to find.</summary>
    public FakeObject AddQueryUser(int number, string name, string sam, string container = "OU=Staff," + DomainDn, int userAccountControl = 0x200, params (string Name, string Value)[] values)
    {
        var item = UserObject(ObjectId(30_000 + number), $"CN={name},{container}", name, sam, $"-{40_000 + number}");
        item.Values["userAccountControl"] = [userAccountControl.ToString(CultureInfo.InvariantCulture)];
        foreach (var (attribute, value) in values)
        {
            item.Values[attribute] = [value];
        }

        _objects.Add(item);
        return item;
    }

    public Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, QuerySearch search, CancellationToken cancellationToken)
    {
        QuerySearches.Add(search);
        AdminCalls.Add($"query by {admin.SamAccountName}");
        var filter = LdapFilterParser.Parse(search.LdapFilter);
        var matches = _objects.Where(item => Matches(item, filter)).ToList();
        return Task.FromResult(new AdminEntryPage([.. matches.Take(search.MaxEntries).Select(item => ToEntry(item, search.Attributes, int.MaxValue))], matches.Count > search.MaxEntries));
    }

    public Task<AdminChangeOutcome> BulkMoveAsync(DirectoryAccount admin, Guid target, string relativeName, string newParent, CancellationToken cancellationToken)
    {
        AdminCalls.Add($"move {target} to {newParent} by {admin.SamAccountName}");
        if (NextMoveOutcome is { } forced)
        {
            NextMoveOutcome = null;
            return Task.FromResult(forced);
        }

        if (_objects.FirstOrDefault(item => item.Id == target) is not { } found)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        var moved = $"{relativeName},{newParent}";
        if (_objects.Any(item => string.Equals(item.DistinguishedName, moved, StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromResult(AdminChangeOutcome.Conflict);
        }

        var old = found.DistinguishedName;
        found.DistinguishedName = moved;
        foreach (var values in _objects.SelectMany(item => item.Values.Values))
        {
            for (var i = 0; i < values.Count; i++)
            {
                if (string.Equals(values[i], old, StringComparison.OrdinalIgnoreCase))
                {
                    values[i] = moved;
                }
            }
        }

        return Task.FromResult(AdminChangeOutcome.Done);
    }

    private bool Matches(FakeObject item, LdapFilterNode filter) => filter switch
    {
        AndFilter and => and.Children.All(child => Matches(item, child)),
        OrFilter or => or.Children.Any(child => Matches(item, child)),
        NotFilter not => !Matches(item, not.Child),
        PresentFilter present => QueryValues(item, present.Attribute).Count > 0,
        CompareFilter compare => QueryValues(item, compare.Attribute).Any(value => Compare(value, compare)),
        SubstringFilter substring => QueryValues(item, substring.Attribute).Any(value => MatchesSubstring(value, substring)),
        ExtensibleFilter { MatchingRule: QueryText.BitAnd } bits =>
            QueryValues(item, bits.Attribute!).Any(value => long.TryParse(value, CultureInfo.InvariantCulture, out var flags) &&
                (flags & long.Parse(bits.Text, CultureInfo.InvariantCulture)) == long.Parse(bits.Text, CultureInfo.InvariantCulture)),
        ExtensibleFilter { MatchingRule: QueryText.InChain, Attribute: "memberOf" } chain => GroupsInChain(item).Contains(chain.Text, StringComparer.OrdinalIgnoreCase),
        _ => throw new InvalidOperationException($"The fake directory doesn't understand {filter}."),
    };

    // objectCategory and memberOf are what AD would answer; everything else is the stored values.
    private List<string> QueryValues(FakeObject item, string attribute)
    {
        if (attribute.Equals("objectCategory", StringComparison.OrdinalIgnoreCase))
        {
            return AdminObjectText.KindOf(item.Values.GetValueOrDefault("objectClass") ?? []) switch
            {
                AdminObjectKind.User or AdminObjectKind.Contact => ["person"],
                AdminObjectKind.Computer => ["computer"],
                AdminObjectKind.Group => ["group"],
                AdminObjectKind.OrganizationalUnit => ["organizationalUnit"],
                _ => ["container"],
            };
        }

        return attribute.Equals("memberOf", StringComparison.OrdinalIgnoreCase)
            ? [.. DirectGroups(item.DistinguishedName).Select(group => group.DistinguishedName)]
            : item.Values.GetValueOrDefault(attribute) ?? [];
    }

    private static bool Compare(string stored, CompareFilter compare)
    {
        if (compare.Operator == FilterOperator.Equal)
        {
            return string.Equals(stored, compare.Text, StringComparison.OrdinalIgnoreCase);
        }

        var order = long.TryParse(stored, CultureInfo.InvariantCulture, out var left) && long.TryParse(compare.Text, CultureInfo.InvariantCulture, out var right)
            ? left.CompareTo(right)
            : string.CompareOrdinal(stored, compare.Text);
        return compare.Operator == FilterOperator.GreaterOrEqual ? order >= 0 : order <= 0;
    }

    private static bool MatchesSubstring(string value, SubstringFilter filter)
    {
        var position = 0;
        if (filter.Initial is { } initial)
        {
            var text = Encoding.UTF8.GetString(initial);
            if (!value.StartsWith(text, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            position = text.Length;
        }

        foreach (var part in filter.Any.Select(Encoding.UTF8.GetString))
        {
            var index = value.IndexOf(part, position, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
            {
                return false;
            }

            position = index + part.Length;
        }

        return filter.Final is not { } final || value[position..].EndsWith(Encoding.UTF8.GetString(final), StringComparison.OrdinalIgnoreCase);
    }

    private IEnumerable<FakeObject> DirectGroups(string dn) =>
        _objects.Where(group => group.Values.GetValueOrDefault("member")?.Contains(dn, StringComparer.OrdinalIgnoreCase) == true);

    private List<string> GroupsInChain(FakeObject item)
    {
        var found = new List<string>();
        var pending = new Queue<string>([item.DistinguishedName]);
        while (pending.TryDequeue(out var dn))
        {
            foreach (var group in DirectGroups(dn).Where(group => !found.Contains(group.DistinguishedName, StringComparer.OrdinalIgnoreCase)))
            {
                found.Add(group.DistinguishedName);
                pending.Enqueue(group.DistinguishedName);
            }
        }

        return found;
    }
}
