using Ship.Channel;

namespace Ship.Broker.Core.People;

/// <summary>
/// One request's view of the <see cref="PeoplePolicy"/>: who may appear, what is searched, and which attributes may be
/// read and shown. Everything that leaves the broker goes through <see cref="ToCard"/> or <see cref="Fields"/>, so an
/// attribute that isn't on the policy's lists is never returned, whatever the directory sends back.
/// </summary>
public sealed class PeopleScope
{
    /// <summary>A value longer than this is cut short.</summary>
    public const int MaxValueLength = 1024;

    /// <summary>At most this many values of a multi-valued attribute are shown.</summary>
    public const int MaxValues = 10;

    private const string NameAttribute = "displayName";
    private const string RdnAttribute = "name";

    private readonly IReadOnlyList<string> _excludeOus;

    /// <param name="excludedPrimaryGroupIds">The primaryGroupID values that also put an account in an excluded group.</param>
    public PeopleScope(PeoplePolicy policy, IReadOnlyList<string> excludedGroupDns, IReadOnlyList<int>? excludedPrimaryGroupIds = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(excludedGroupDns);
        Policy = policy;
        SearchBases = Dns(policy.SearchBases);
        _excludeOus = Dns(policy.ExcludeOus);
        SearchAttributes = [.. policy.SearchAttributes.Select(name => name?.Trim()).Where(PeopleDirectoryText.IsUsableAttribute).Distinct(StringComparer.OrdinalIgnoreCase)!];
        ResultFields = Usable(policy.ResultFields);
        DetailFields = Usable(policy.DetailFields);
        VisibilityFilter = PeopleDirectoryText.VisibilityFilter(policy.ExcludeDisabled, excludedGroupDns, excludedPrimaryGroupIds);
    }

    public PeoplePolicy Policy { get; }

    /// <summary>Normalized search bases; empty means the whole domain.</summary>
    public IReadOnlyList<string> SearchBases { get; }

    // What a home has no use for.
    private static readonly HashSet<string> CompanyAttributes = new(["title", "department", "company"], StringComparer.OrdinalIgnoreCase);

    /// <summary>The same scope without job title, department and company, searched or shown (Home mode).</summary>
    public PeopleScope WithoutCompanyAttributes() => new(this);

    private PeopleScope(PeopleScope all)
    {
        Policy = all.Policy;
        SearchBases = all.SearchBases;
        _excludeOus = all._excludeOus;
        SearchAttributes = [.. all.SearchAttributes.Where(name => !CompanyAttributes.Contains(name))];
        ResultFields = [.. all.ResultFields.Where(field => !CompanyAttributes.Contains(field.Attribute))];
        DetailFields = [.. all.DetailFields.Where(field => !CompanyAttributes.Contains(field.Attribute))];
        VisibilityFilter = all.VisibilityFilter;
    }

    /// <summary>The policy's search attributes that are usable, without repeats.</summary>
    public IReadOnlyList<string> SearchAttributes { get; }

    public IReadOnlyList<PeopleField> ResultFields { get; }

    public IReadOnlyList<PeopleField> DetailFields { get; }

    /// <summary>
    /// The LDAP filter everyone shown has to match (people, not disabled, not in an excluded group, whether through memberOf
    /// or the primary group).
    /// </summary>
    public string VisibilityFilter { get; }

    /// <summary>The attributes a card needs: the name and the result fields.</summary>
    public IReadOnlyList<string> CardAttributes => Attributes(ResultFields);

    /// <summary>The attributes a person's details need: the name, the result fields and the detail fields.</summary>
    public IReadOnlyList<string> DetailAttributes => Attributes([.. ResultFields, .. DetailFields]);

    /// <summary>
    /// Whether the policy lets <paramref name="entry"/> appear: inside a search base, outside every excluded OU, and
    /// enabled unless disabled accounts are allowed. Checked on everything the directory returns, on top of the filter.
    /// </summary>
    public bool IsVisible(PersonEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return (entry.Enabled || !Policy.ExcludeDisabled) &&
               (SearchBases.Count == 0 || SearchBases.Any(baseDn => PeopleDirectoryText.IsWithin(entry.DistinguishedName, baseDn))) &&
               !_excludeOus.Any(ou => PeopleDirectoryText.IsWithin(entry.DistinguishedName, ou));
    }

    public PersonCard ToCard(PersonEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return new PersonCard(entry.Id, NameOf(entry), Fields(entry, ResultFields));
    }

    /// <summary><paramref name="fields"/> that have a value on <paramref name="entry"/>, in order, with the policy's labels.</summary>
    public static IReadOnlyList<PersonField> Fields(PersonEntry entry, IReadOnlyList<PeopleField> fields)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(fields);
        var result = new List<PersonField>();
        foreach (var field in fields)
        {
            var values = Values(entry, field.Attribute);
            if (values.Count > 0)
            {
                result.Add(new PersonField(field.Attribute, field.Label.Trim(), PeopleDirectoryText.KindOf(field.Attribute), values));
            }
        }

        return result;
    }

    /// <summary>The name shown for a person: displayName, or the object's own name when there's none.</summary>
    public static string NameOf(PersonEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return Values(entry, NameAttribute).FirstOrDefault() ?? Values(entry, RdnAttribute).FirstOrDefault() ?? "Unnamed";
    }

    /// <summary>Orders people by name, the way a list of people reads.</summary>
    public static IEnumerable<PersonEntry> Sorted(IEnumerable<PersonEntry> entries) =>
        entries.OrderBy(NameOf, StringComparer.CurrentCultureIgnoreCase).ThenBy(entry => entry.Id);

    private static List<string> Values(PersonEntry entry, string attribute) =>
        entry.Attributes.TryGetValue(attribute, out var values) || TryGetIgnoringCase(entry, attribute, out values)
            ? [.. values.Select(value => value?.Trim()).Where(value => !string.IsNullOrEmpty(value)).Take(MaxValues)
                .Select(value => value!.Length > MaxValueLength ? value[..MaxValueLength] : value)]
            : [];

    // The directory's dictionary is usually case-insensitive already; a plain one still works.
    private static bool TryGetIgnoringCase(PersonEntry entry, string attribute, out IReadOnlyList<string> values)
    {
        foreach (var (name, found) in entry.Attributes)
        {
            if (string.Equals(name, attribute, StringComparison.OrdinalIgnoreCase))
            {
                values = found;
                return true;
            }
        }

        values = [];
        return false;
    }

    private static IReadOnlyList<string> Attributes(IEnumerable<PeopleField> fields) =>
        [.. new[] { NameAttribute, RdnAttribute }.Concat(fields.Select(field => field.Attribute)).Distinct(StringComparer.OrdinalIgnoreCase)];

    private static IReadOnlyList<PeopleField> Usable(IEnumerable<PeopleField> fields) =>
        [.. fields
            .Where(field => field is not null && PeopleDirectoryText.IsUsableAttribute(field.Attribute?.Trim()))
            .Select(field => PeopleField.Of(field.Attribute.Trim(), string.IsNullOrWhiteSpace(field.Label) ? field.Attribute.Trim() : field.Label.Trim()))];

    private static IReadOnlyList<string> Dns(IEnumerable<string> values) =>
        [.. values.Where(value => !string.IsNullOrWhiteSpace(value)).Select(PeopleDirectoryText.NormalizeDn).Distinct(StringComparer.OrdinalIgnoreCase)];
}
