using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.People;
using Ship.Broker.Core.Settings;

namespace Ship.Ldap;

/// <summary>
/// The <c>DirectLdap</c> section of the policy in direct LDAP mode (<c>/config/policy.json</c>). Without a broker there is no
/// way to act as the signed-in user, so everything runs with the service account's rights; these settings say how far
/// SHIP may use them. The section only exists in direct LDAP mode.
/// </summary>
/// <example>
/// <code>
/// "DirectLdap": {
///   "AdminOus": [ "OU=Staff,DC=example,DC=com" ],
///   "ProtectedGroups": [ "Domain Admins" ],
///   "RecoveryEmailAttribute": "otherMailbox"
/// }
/// </code>
/// </example>
[SettingsSection("Direct LDAP", Description = "SHIP connects to the directory itself, with a service account, instead of through a broker. These settings limit what it does with that account's rights.", Order = 95)]
public sealed class DirectLdapPolicy : IValidatableObject
{
    public const string SectionName = "DirectLdap";

    /// <summary>
    /// OUs (sub-OUs included) whose accounts the directory admin console may change with the service account's rights:
    /// reset passwords, unlock, enable, disable, clear security questions. Default: <c>[]</c>, so the console can look but
    /// not change anything.
    /// </summary>
    [Display(Name = "OUs the admin console may change", Description = "Admins can reset, unlock, enable, disable and clear security questions only for accounts in these OUs (sub-OUs included), using the service account's rights. Leave it empty to make the console read-only.", Order = 10)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(50)]
    public IReadOnlyList<string> AdminOus { get; set; } = [];

    /// <summary>
    /// Groups (by name or distinguished name) whose members, nested ones included, count as protected accounts, like
    /// accounts with adminCount=1 in Active Directory. Members of the admin group always count. Default: <c>[]</c>.
    /// </summary>
    [Display(Name = "Protected groups", Description = "Members (nested included) count as protected accounts: forgotten-password recovery leaves them out unless a recovery profile allows it, and admin changes need a recent sign-in. Members of the admin group always count.", Order = 20)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(50)]
    public IReadOnlyList<string> ProtectedGroups { get; set; } = [];

    /// <summary>
    /// Where users' recovery email address is kept. Default: none, which means <c>otherMailbox</c> in Active Directory and
    /// Samba, and no recovery email in OpenLDAP (inetOrgPerson has no attribute for it).
    /// </summary>
    [Display(Name = "Recovery email attribute", Description = "Leave empty to use otherMailbox in Active Directory and Samba. OpenLDAP's inetOrgPerson has no such attribute: name one your schema has, or leave it empty to go without recovery email.", Order = 30)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [RegularExpression(PeopleDirectoryText.AttributeNamePattern, ErrorMessage = "Enter an attribute name, such as otherMailbox.")]
    public string? RecoveryEmailAttribute { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (AdminOus.Any(ou => !LdapConnectionSettings.IsDistinguishedName(ou)))
        {
            yield return new ValidationResult("Each OU must be a distinguished name, such as OU=Staff,DC=example,DC=com.", [nameof(AdminOus)]);
        }

        if (ProtectedGroups.Any(string.IsNullOrWhiteSpace))
        {
            yield return new ValidationResult("Remove the empty group.", [nameof(ProtectedGroups)]);
        }

        if (RecoveryEmailAttribute is { Length: > 0 } attribute && !PeopleDirectoryText.IsUsableAttribute(attribute))
        {
            yield return new ValidationResult("That attribute can't hold a recovery email.", [nameof(RecoveryEmailAttribute)]);
        }
    }
}
