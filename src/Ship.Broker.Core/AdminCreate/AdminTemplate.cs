using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>One template in <see cref="AdminTemplatesPolicy.Templates"/>.</summary>
/// <example>
/// <code>
/// { "Name": "Staff", "Kind": "User", "DefaultOu": "OU=Staff,DC=example,DC=com", "UpnSuffix": "example.com",
///   "Attributes": [ { "Attribute": "company", "Value": "Example Ltd" } ], "Groups": [ "Staff" ] }
/// </code>
/// </example>
public sealed class AdminTemplate : IValidatableObject
{
    /// <summary>Shown in the wizard and the event log. Default: "Template".</summary>
    [Display(Name = "Name", GroupName = "Template", Order = 1)]
    [Required]
    [MaxLength(64)]
    public string Name { get; set; } = "Template";

    /// <summary>What it creates. Default: User.</summary>
    [Display(Name = "Creates", GroupName = "Template", Order = 2)]
    public AdminNewObjectKind Kind { get; set; } = AdminNewObjectKind.User;

    /// <summary>Distinguished name of the OU or container objects made from it go to, unless the admin picks another. Default: none.</summary>
    [Display(Name = "Default OU", Description = "Where new objects go unless the admin picks another place. It must exist when the template is used.", GroupName = "Template", Order = 3)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(1024)]
    public string? DefaultOu { get; set; }

    /// <summary>Values set on every object made from it, for attributes on <see cref="AdminTemplateDefaults"/>'s list for its kind. Default: none.</summary>
    [Display(Name = "Attribute values", Description = "Set on every object made from this template. Only plain descriptive attributes are allowed (for users: description, title, department, company, office, phone, address and the like); each value is checked against the schema.", GroupName = "Template", Order = 4)]
    [MaxLength(30)]
    public IReadOnlyList<AdminTemplateDefault> Attributes { get; set; } = [];

    /// <summary>Groups (sAMAccountName or distinguished name) objects made from it join. Not for OUs. Default: none.</summary>
    [Display(Name = "Groups", Description = "New objects join these groups (not for OUs). Each group must exist when the template is used.", GroupName = "Template", Order = 5)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(50)]
    public IReadOnlyList<string> Groups { get; set; } = [];

    /// <summary>Users: the UPN suffix the wizard picks first. It must be one of the forest's. Default: the AD DNS domain.</summary>
    [Display(Name = "Sign-in name suffix", Description = "Users only: the part after the @ in the sign-in name, for example example.com. It must be the AD DNS domain or one of the forest's UPN suffixes.", GroupName = "Users", Order = 10)]
    [MaxLength(255)]
    public string? UpnSuffix { get; set; }

    /// <summary>Users: tick "must change the password at next sign-in". Default: on.</summary>
    [Display(Name = "Must change the password at next sign-in", GroupName = "Users", Order = 11)]
    public bool MustChangePassword { get; set; } = true;

    /// <summary>Users: tick "password never expires". Default: off.</summary>
    [Display(Name = "Password never expires", GroupName = "Users", Order = 12)]
    public bool PasswordNeverExpires { get; set; }

    /// <summary>Users: create the account disabled. Default: off.</summary>
    [Display(Name = "Create the account disabled", GroupName = "Users", Order = 13)]
    public bool Disabled { get; set; }

    /// <summary>Groups: the scope the wizard picks first. Default: Global.</summary>
    [Display(Name = "Group scope", GroupName = "Groups", Order = 20)]
    public AdminNewGroupScope GroupScope { get; set; } = AdminNewGroupScope.Global;

    /// <summary>Groups: security group (on) or distribution group (off). Default: on.</summary>
    [Display(Name = "Security group", Description = "Off makes a distribution group, which can't be used in permissions.", GroupName = "Groups", Order = 21)]
    public bool SecurityGroup { get; set; } = true;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var allowed = AdminTemplateDefaults.For(Kind);
        foreach (var attribute in Attributes.Where(attribute => attribute is not null))
        {
            var name = attribute.Attribute.Trim();
            if (!allowed.Contains(name))
            {
                yield return new ValidationResult(
                    $"Templates for this kind of object can't set {name}. They can set: {string.Join(", ", allowed.Order(StringComparer.OrdinalIgnoreCase))}.", [nameof(Attributes)]);
                yield break;
            }

            if (!seen.Add(name))
            {
                yield return new ValidationResult($"{name} is listed twice.", [nameof(Attributes)]);
                yield break;
            }
        }

        if (Kind == AdminNewObjectKind.OrganizationalUnit && Groups.Count > 0)
        {
            yield return new ValidationResult("OUs can't join groups. Remove the groups, or make this a template for another kind of object.", [nameof(Groups)]);
        }

        if (!string.IsNullOrWhiteSpace(UpnSuffix))
        {
            if (Kind != AdminNewObjectKind.User)
            {
                yield return new ValidationResult("Only templates for users have a sign-in name suffix.", [nameof(UpnSuffix)]);
            }
            else if (!AdminNewObjectRules.IsDomainName(UpnSuffix.Trim()))
            {
                yield return new ValidationResult($"\"{UpnSuffix.Trim()}\" isn't a domain name, for example example.com.", [nameof(UpnSuffix)]);
            }
        }

        if (Kind == AdminNewObjectKind.User && MustChangePassword && PasswordNeverExpires)
        {
            yield return new ValidationResult(
                "A password that never expires can't be made to change at next sign-in (Windows ignores it). Turn one of them off.", [nameof(MustChangePassword), nameof(PasswordNeverExpires)]);
        }
    }
}
