using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>One attribute value in <see cref="AdminTemplate.Attributes"/>.</summary>
public sealed class AdminTemplateDefault : IValidatableObject
{
    /// <summary>The attribute's lDAPDisplayName, for example department. Default: none.</summary>
    [Display(Name = "Attribute", Order = 1)]
    [Required]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(64)]
    public string Attribute { get; set; } = string.Empty;

    /// <summary>The value, as text. It's checked against the attribute's syntax when the template is saved and used. Default: none.</summary>
    [Display(Name = "Value", Order = 2)]
    [Required]
    [MaxLength(1024)]
    public string Value { get; set; } = string.Empty;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Value.Any(c => char.IsControl(c)))
        {
            yield return new ValidationResult("Use a single line without control characters.", [nameof(Value)]);
        }
    }
}
