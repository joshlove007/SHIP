using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// The <c>AdminTemplates</c> section of the broker policy (<c>policy.json</c> on the DC): named templates the admin console's
/// "New" wizards offer, with a default OU, values for a short list of attributes, and groups to join. Templates only fill
/// in defaults: the object is still created as the admin, so Active Directory's permissions decide, and every value is
/// checked again (against the schema, and the OU and groups looked up) each time a template is used.
/// </summary>
/// <example>
/// <code>
/// "AdminTemplates": {
///   "Templates": [
///     { "Name": "Staff", "Kind": "User", "DefaultOu": "OU=Staff,DC=example,DC=com", "UpnSuffix": "example.com",
///       "Attributes": [ { "Attribute": "company", "Value": "Example Ltd" }, { "Attribute": "department", "Value": "Sales" } ],
///       "Groups": [ "Staff" ] },
///     { "Name": "Team group", "Kind": "Group", "DefaultOu": "OU=Groups,DC=example,DC=com", "GroupScope": "Universal" }
///   ]
/// }
/// </code>
/// </example>
[SettingsSection("Object templates", Description = "Templates the directory admin console offers when it creates users, groups, OUs, contacts and computers: where they go, values to fill in and groups to join.", Order = 15)]
public sealed class AdminTemplatesPolicy : IValidatableObject
{
    public const string SectionName = "AdminTemplates";

    /// <summary>The templates, offered in this order. Default: none.</summary>
    [Display(Name = "Templates", Description = "Offered in this order in the New wizard for their kind of object. Each one is checked against the directory when it's saved and again whenever it's used.", Order = 10)]
    [MaxLength(50)]
    public IReadOnlyList<AdminTemplate> Templates { get; set; } = [];

    /// <summary>The templates for one kind of object, in order.</summary>
    public IEnumerable<AdminTemplate> For(Ship.Channel.AdminNewObjectKind kind) => Templates.Where(template => template is not null && template.Kind == kind);

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var template in Templates.Where(template => template is not null))
        {
            if (!names.Add(template.Name.Trim()))
            {
                yield return new ValidationResult($"There are two templates called \"{template.Name.Trim()}\". Give each one its own name.", [nameof(Templates)]);
                yield break;
            }
        }
    }
}
