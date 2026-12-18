using System.ComponentModel.DataAnnotations;
using System.Reflection;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>One setting of a policy class, as found by <see cref="SettingsSchema"/>.</summary>
internal sealed class SettingDescriptor
{
    public required PropertyInfo Property { get; init; }

    public string Key => Property.Name;

    public required string Label { get; init; }

    public string? Description { get; init; }

    public string? Group { get; init; }

    public int Order { get; init; }

    public required SettingKind Kind { get; init; }

    public SettingEditorKind Editor { get; init; }

    /// <summary>The value's type without <see cref="Nullable{T}"/>; for lists, the item type.</summary>
    public required Type ValueType { get; init; }

    /// <summary>Whether no value (null) is allowed.</summary>
    public bool Optional { get; init; }

    public IReadOnlyList<ValidationAttribute> Validators { get; init; } = [];

    /// <summary>The settings inside a group, or inside each item of a list of groups.</summary>
    public IReadOnlyList<SettingDescriptor> Children { get; init; } = [];

    public IReadOnlyList<SettingChoice>? Choices { get; init; }

    public bool IsSecret => Kind == SettingKind.Secret;

    /// <summary>False for secrets, which never live in the policy file.</summary>
    public bool IsStored => !IsSecret && Property.CanWrite;
}
