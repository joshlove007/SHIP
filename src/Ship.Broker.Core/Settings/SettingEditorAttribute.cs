namespace Ship.Broker.Core.Settings;

/// <summary>How the Settings area edits a policy property when its type alone isn't enough to choose.</summary>
public enum SettingEditor
{
    /// <summary>Chosen from the property type: switch, number, text, list of text, list of objects, enum dropdown.</summary>
    Default,

    /// <summary>An LDAP distinguished name, such as an OU (offers a directory picker).</summary>
    DistinguishedName,

    /// <summary>An AD group, by sAMAccountName or distinguished name (offers a group picker).</summary>
    Group,

    /// <summary>The lDAPDisplayName of an attribute (offers the schema's attributes).</summary>
    LdapAttribute,

    /// <summary>Longer free text, such as an email body.</summary>
    MultilineText,

    /// <summary>Write-only: the value is never sent back to the portal, only whether one is set.</summary>
    Secret,

    /// <summary>An app tile's icon: a built-in one, an uploaded image or the site's own icon (offers all three).</summary>
    AppIcon,

    /// <summary>Shown but never edited in the form: something an action sets (for example an app's client secret hash).</summary>
    ReadOnly,

    /// <summary>Text compared exactly, case included (for example redirect URIs): a list may hold two that differ only in case.</summary>
    ExactText,

    /// <summary>A tab's path on a docked portal: a hash link to it (<c>/#SHIP</c>) is turned into the path.</summary>
    PortalTab,
}

/// <summary>Picks a specific editor for a policy property in the Settings area.</summary>
[AttributeUsage(AttributeTargets.Property)]
public sealed class SettingEditorAttribute(SettingEditor editor) : Attribute
{
    public SettingEditor Editor { get; } = editor;
}

/// <summary>
/// Marks a policy class as a page in the Settings area. Its properties are the settings, described with
/// <see cref="System.ComponentModel.DataAnnotations.DisplayAttribute"/> (Name, Description, GroupName, Order) and validated
/// with the usual DataAnnotations (<c>Range</c>, <c>RegularExpression</c>, <c>Required</c>, <c>MaxLength</c>).
/// </summary>
[AttributeUsage(AttributeTargets.Class)]
public sealed class SettingsSectionAttribute(string title) : Attribute
{
    public string Title { get; } = title;

    public string? Description { get; init; }

    /// <summary>Where the page appears in the Settings menu (lower first).</summary>
    public int Order { get; init; }
}
