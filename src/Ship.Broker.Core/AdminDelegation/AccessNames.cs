namespace Ship.Broker.Core.AdminDelegation;

/// <summary>A class or attribute in the schema: its lDAPDisplayName and schemaIDGUID (and, for attributes, the property set it's in).</summary>
public sealed record SchemaName(string Name, Guid Id, Guid? PropertySet = null);

/// <summary>
/// A controlAccessRight in CN=Extended-Rights: its cn (such as User-Force-Change-Password), display name, rightsGuid and
/// what it is (validAccesses: 0x100 an extended right, 0x8 a validated write, 0x30 a property set).
/// </summary>
public sealed record RightName(string Name, string DisplayName, Guid Id, int ValidAccesses)
{
    public bool IsExtendedRight => (ValidAccesses & AccessRights.ControlAccess) != 0;

    public bool IsValidatedWrite => (ValidAccesses & AccessRights.Self) != 0;

    public bool IsPropertySet => (ValidAccesses & (AccessRights.ReadProperty | AccessRights.WriteProperty)) != 0;
}

/// <summary>What the GUIDs in permission entries stand for, as read from the schema and the forest's extended rights.</summary>
public sealed record AccessNames(IReadOnlyList<SchemaName> Classes, IReadOnlyList<SchemaName> Attributes, IReadOnlyList<RightName> Rights);

/// <summary>Looks up names and GUIDs from <see cref="AccessNames"/>, both ways.</summary>
public sealed class AccessNameCatalog
{
    private readonly Dictionary<Guid, string> _names = [];
    private readonly Dictionary<string, SchemaName> _classes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, SchemaName> _attributes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RightName> _rights = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<Guid, SchemaName> _attributesById = [];
    private readonly Dictionary<Guid, RightName> _rightsById = [];

    public AccessNameCatalog(AccessNames names)
    {
        ArgumentNullException.ThrowIfNull(names);
        Names = names;
        // Extended rights first, so a GUID that's both (it shouldn't be) reads as the right ADUC would name.
        foreach (var right in names.Rights)
        {
            _rights.TryAdd(right.Name, right);
            _rightsById.TryAdd(right.Id, right);
            _names.TryAdd(right.Id, right.DisplayName);
        }

        foreach (var item in names.Classes)
        {
            _classes.TryAdd(item.Name, item);
            _names.TryAdd(item.Id, item.Name);
        }

        foreach (var item in names.Attributes)
        {
            _attributes.TryAdd(item.Name, item);
            _attributesById.TryAdd(item.Id, item);
            _names.TryAdd(item.Id, item.Name);
        }
    }

    public AccessNames Names { get; }

    public bool IsEmpty => _names.Count == 0;

    public static AccessNameCatalog Empty { get; } = new(new AccessNames([], [], []));

    /// <summary>The name of whatever the GUID stands for, or the GUID itself when it isn't known.</summary>
    public string Name(Guid id) => _names.TryGetValue(id, out var name) ? name : id.ToString("D");

    public bool Knows(Guid id) => _names.ContainsKey(id);

    /// <summary>What a property right is about: the attribute's name, else the property set's, else the GUID.</summary>
    public string PropertyName(Guid id) =>
        _attributesById.TryGetValue(id, out var attribute) ? attribute.Name : _rightsById.TryGetValue(id, out var set) ? set.DisplayName : Name(id);

    /// <summary>An extended right or validated write by its display name (the attribute a validated write shares its GUID with aside).</summary>
    public string RightDisplayName(Guid id) => _rightsById.TryGetValue(id, out var right) ? right.DisplayName : Name(id);

    public SchemaName? Class(string name) => _classes.GetValueOrDefault(name);

    public SchemaName? Attribute(string name) => _attributes.GetValueOrDefault(name);

    public SchemaName? Attribute(Guid id) => _attributesById.GetValueOrDefault(id);

    public RightName? Right(string name) => _rights.GetValueOrDefault(name);

    /// <summary>The attributes in a property set (whose attributeSecurityGUID is the set's rightsGuid).</summary>
    public IEnumerable<SchemaName> InSet(Guid set) => _attributesById.Values.Where(attribute => attribute.PropertySet == set);

    public IEnumerable<RightName> Rights => _rights.Values;
}
