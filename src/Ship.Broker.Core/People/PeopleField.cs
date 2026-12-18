using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.People;

/// <summary>One attribute shown for a person, with the label people see.</summary>
public sealed class PeopleField
{
    /// <summary>The attribute's lDAPDisplayName, for example <c>title</c>.</summary>
    [Display(Name = "Attribute", Description = "The attribute's LDAP name, for example title or telephoneNumber.", Order = 1)]
    [Required]
    [RegularExpression(PeopleDirectoryText.AttributeNamePattern, ErrorMessage = "Use an attribute's LDAP name, for example title.")]
    [SettingEditor(SettingEditor.LdapAttribute)]
    public string Attribute { get; set; } = string.Empty;

    /// <summary>What the portal calls it, for example <c>Job title</c>.</summary>
    [Display(Name = "Label", Description = "What the portal calls it, for example Job title.", Order = 2)]
    [Required]
    [MaxLength(60)]
    public string Label { get; set; } = string.Empty;

    public static PeopleField Of(string attribute, string label) => new() { Attribute = attribute, Label = label };
}
