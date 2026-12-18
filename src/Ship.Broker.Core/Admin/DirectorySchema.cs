namespace Ship.Broker.Core.Admin;

/// <summary>An attributeSchema object: how an attribute is stored and who may write it.</summary>
/// <param name="Syntax">attributeSyntax, such as 2.5.5.12 for Unicode strings.</param>
/// <param name="OmSyntax">oMSyntax, which tells apart syntaxes that share an attributeSyntax (UTC and generalized time).</param>
/// <param name="SystemFlags">Bit 0x4 marks attributes Active Directory constructs when they're read.</param>
/// <param name="LinkId">Odd link IDs are back links (memberOf), which change only from the forward link's side.</param>
/// <param name="SearchFlags">Bit 0x80 marks confidential attributes.</param>
public sealed record AttributeDefinition(
    string Name,
    string Syntax,
    int OmSyntax,
    bool IsSingleValued,
    bool IsSystemOnly = false,
    int SystemFlags = 0,
    int? LinkId = null,
    int SearchFlags = 0,
    long? RangeLower = null,
    long? RangeUpper = null)
{
    public bool IsConstructed => (SystemFlags & 0x4) != 0;

    public bool IsBackLink => LinkId is { } id && id % 2 != 0;
}

/// <summary>A classSchema object: its superclass, auxiliary classes and the attributes it may and must have (system and admin-added combined).</summary>
public sealed record ClassDefinition(
    string Name,
    string? SubClassOf,
    IReadOnlyList<string> AuxiliaryClasses,
    IReadOnlyList<string> MayContain,
    IReadOnlyList<string> MustContain);

/// <summary>The parts of the schema the attribute editor needs.</summary>
public sealed class DirectorySchema
{
    private readonly Dictionary<string, ClassDefinition> _classes;
    private readonly Dictionary<string, AttributeDefinition> _attributes;

    public DirectorySchema(IEnumerable<ClassDefinition> classes, IEnumerable<AttributeDefinition> attributes)
    {
        ArgumentNullException.ThrowIfNull(classes);
        ArgumentNullException.ThrowIfNull(attributes);
        _classes = new Dictionary<string, ClassDefinition>(StringComparer.OrdinalIgnoreCase);
        foreach (var ClassDefinition in classes)
        {
            _classes[ClassDefinition.Name] = ClassDefinition;
        }

        _attributes = new Dictionary<string, AttributeDefinition>(StringComparer.OrdinalIgnoreCase);
        foreach (var attribute in attributes)
        {
            _attributes[attribute.Name] = attribute;
        }
    }

    public int ClassCount => _classes.Count;

    public AttributeDefinition? Attribute(string name) => _attributes.GetValueOrDefault(name);

    /// <summary>
    /// Every attribute an object of these classes may have, with the ones it must have: the classes' own lists, those of
    /// their superclasses up to <c>top</c>, and those of their auxiliary classes (static ones from the schema and dynamic
    /// ones listed in the object's objectClass), with their superclasses too.
    /// </summary>
    public (IReadOnlySet<string> Allowed, IReadOnlySet<string> Required) AllowedFor(IEnumerable<string> objectClasses)
    {
        ArgumentNullException.ThrowIfNull(objectClasses);
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var required = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pending = new Stack<string>(objectClasses);
        while (pending.TryPop(out var name))
        {
            if (!visited.Add(name) || !_classes.TryGetValue(name, out var ClassDefinition))
            {
                continue;
            }

            allowed.UnionWith(ClassDefinition.MayContain);
            allowed.UnionWith(ClassDefinition.MustContain);
            required.UnionWith(ClassDefinition.MustContain);
            if (ClassDefinition.SubClassOf is { } parent && !string.Equals(parent, name, StringComparison.OrdinalIgnoreCase))
            {
                pending.Push(parent);
            }

            foreach (var auxiliary in ClassDefinition.AuxiliaryClasses)
            {
                pending.Push(auxiliary);
            }
        }

        return (allowed, required);
    }
}
