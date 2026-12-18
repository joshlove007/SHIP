using System.Text;

namespace Ship.Ldap.Client;

/// <summary>An entry as the server returned it. Attribute names compare without regard to case, as LDAP's do.</summary>
internal sealed class LdapEntry(string distinguishedName, IReadOnlyDictionary<string, IReadOnlyList<byte[]>> attributes)
{
    private readonly Dictionary<string, IReadOnlyList<byte[]>> _attributes = new(attributes, StringComparer.OrdinalIgnoreCase);

    public string DistinguishedName { get; } = distinguishedName;

    public IEnumerable<string> AttributeNames => _attributes.Keys;

    public bool Has(string attribute) => _attributes.TryGetValue(attribute, out var values) && values.Count > 0;

    public IReadOnlyList<byte[]> Bytes(string attribute) => _attributes.TryGetValue(attribute, out var values) ? values : [];

    public byte[]? FirstBytes(string attribute) => Bytes(attribute) is [var first, ..] ? first : null;

    public string[] Texts(string attribute) => [.. Bytes(attribute).Select(Encoding.UTF8.GetString)];

    public string? Text(string attribute) => FirstBytes(attribute) is { } bytes ? Encoding.UTF8.GetString(bytes) : null;

    public override string ToString() => DistinguishedName;
}
