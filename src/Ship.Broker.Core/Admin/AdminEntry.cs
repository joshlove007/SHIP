using System.Globalization;
using System.Text;

namespace Ship.Broker.Core.Admin;

/// <summary>An attribute's raw values. <see cref="Truncated"/> when it had more than the broker reads.</summary>
public sealed record AdminEntryValues(IReadOnlyList<byte[]> Values, bool Truncated = false);

/// <summary>One directory entry as LDAP returned it: its DN and the raw values of the attributes that were asked for and are set.</summary>
public sealed class AdminEntry
{
    private readonly Dictionary<string, AdminEntryValues> _attributes;

    public AdminEntry(string distinguishedName, IEnumerable<KeyValuePair<string, AdminEntryValues>> attributes)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(attributes);
        DistinguishedName = AdminObjectText.ParseLink(distinguishedName).DistinguishedName;
        _attributes = new Dictionary<string, AdminEntryValues>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, values) in attributes)
        {
            _attributes[name] = values;
        }
    }

    public string DistinguishedName { get; }

    public IReadOnlyDictionary<string, AdminEntryValues> Attributes => _attributes;

    public bool Has(string name) => _attributes.TryGetValue(name, out var values) && values.Values.Count > 0;

    public IReadOnlyList<byte[]> Raw(string name) => _attributes.TryGetValue(name, out var values) ? values.Values : [];

    public bool IsTruncated(string name) => _attributes.TryGetValue(name, out var values) && values.Truncated;

    public IReadOnlyList<string> Texts(string name) => [.. Raw(name).Select(value => Encoding.UTF8.GetString(value))];

    public string? Text(string name) => Raw(name) is [var first, ..] ? Encoding.UTF8.GetString(first) : null;

    public byte[]? Bytes(string name) => Raw(name) is [var first, ..] ? first : null;

    public long? Number(string name) => long.TryParse(Text(name), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) ? value : null;

    public bool Flag(string name) => string.Equals(Text(name), "TRUE", StringComparison.OrdinalIgnoreCase);

    public override string ToString() => $"{nameof(AdminEntry)} {{ {DistinguishedName}, {_attributes.Count} attribute(s) }}";
}
