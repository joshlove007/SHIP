using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// The <c>AdminLifecycle</c> section of the broker policy: what the directory admin console's Copy, Rename, Move and Delete
/// may do. Active Directory's own permissions still decide for each admin; these settings only narrow them.
/// </summary>
/// <example>
/// <code>
/// "AdminLifecycle": {
///   "AllowDelete": true,
///   "AllowSubtreeDelete": false,
///   "MaxSubtreeDelete": 500,
///   "MaxBulkMove": 100,
///   "CopyAttributes": [ "company", "department", "title", "manager" ]
/// }
/// </code>
/// </example>
[SettingsSection("Copy, rename, move and delete", Description = "What the directory admin console may do when admins copy users and rename, move or delete objects. Active Directory's own permissions still apply.", Order = 12)]
public sealed class AdminLifecyclePolicy : IValidatableObject
{
    public const string SectionName = "AdminLifecycle";

    /// <summary>The attributes a copy of a user gets by default: ADUC's, plus job title.</summary>
    public static IReadOnlyList<string> DefaultCopyAttributes { get; } =
    [
        "company", "department", "title", "physicalDeliveryOfficeName", "streetAddress", "postOfficeBox", "l", "st", "postalCode", "c", "co",
        "countryCode", "manager", "profilePath", "homeDirectory", "homeDrive", "scriptPath",
    ];

    /// <summary>
    /// What a copy never takes, whatever the policy lists: names and sign-in names, identifiers, passwords and other secrets,
    /// contact details that belong to one person (email, phones, the recovery email), photos, certificates and keys, account
    /// flags and memberships (groups are copied as memberships, and the account options are chosen in the form).
    /// </summary>
    public static IReadOnlySet<string> NeverCopy { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "cn", "name", "distinguishedName", "objectGUID", "objectSid", "sIDHistory", "sAMAccountName", "userPrincipalName", "displayName",
        "givenName", "sn", "initials", "middleName", "mail", "proxyAddresses", "targetAddress", "mailNickname", "legacyExchangeDN",
        "otherMailbox", "mobile", "otherMobile", "homePhone", "otherHomePhone", "pager", "otherPager", "telephoneNumber", "otherTelephone",
        "ipPhone", "otherIpPhone", "thumbnailPhoto", "jpegPhoto", "photo", "thumbnailLogo", "userCertificate", "userSMIMECertificate",
        "altSecurityIdentities", "msDS-KeyCredentialLink", "servicePrincipalName", "employeeID", "employeeNumber", "adminCount",
        "member", "memberOf", "primaryGroupID", "userAccountControl", "pwdLastSet", "accountExpires", "lockoutTime",
        "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-SupportedEncryptionTypes", "adminDescription",
        "info", "description",
    };

    /// <summary>Lets admins delete users, groups, computers, contacts and empty OUs. Default: on.</summary>
    [Display(Name = "Delete objects", Description = "Lets admins delete users, groups, computers, contacts and empty OUs, after typing the name to confirm. Objects protected from accidental deletion need that cleared first.", Order = 10)]
    public bool AllowDelete { get; set; } = true;

    /// <summary>
    /// Lets admins delete an OU or container together with everything inside it, after confirming how many objects that is.
    /// Default: off.
    /// </summary>
    [Display(Name = "Delete OUs with what's inside", Description = "Lets admins delete an OU together with everything in it, after confirming how many objects that is. Nothing inside may be critical, and objects protected from accidental deletion stop it.", Order = 20)]
    public bool AllowSubtreeDelete { get; set; }

    /// <summary>The most objects an OU may hold (at every level) to be deleted with what's inside. Default: 500.</summary>
    [Display(Name = "Most objects deleted with an OU", Description = "An OU with more objects inside (at every level) isn't deleted with what's inside; empty it in smaller steps instead.", Order = 30)]
    [Range(1, 5000)]
    public int MaxSubtreeDelete { get; set; } = 500;

    /// <summary>The most objects moved in one go. Default: 100.</summary>
    [Display(Name = "Most objects moved at once", Description = "How many objects one move may take, for example from an OU's contents.", Order = 40)]
    [Range(1, AdminMoveRequest.MaxTargets)]
    public int MaxBulkMove { get; set; } = 100;

    /// <summary>
    /// The attributes a copy of a user gets from the original (lDAPDisplayName), shown in the form so the admin can change or
    /// drop each one. Names, sign-in names, email, phones, passwords, recovery details, photos and other identity attributes
    /// are never copied. Default: company, department, job title, office, address, manager, and profile and home folder paths.
    /// </summary>
    [Display(Name = "Attributes a copied user gets", Description = "Copied from the original user when an admin uses Copy, and shown so they can be changed first. Names, sign-in names, email, phone numbers, passwords, recovery details, photos and other identity attributes are never copied.", Order = 50)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(50)]
    public IReadOnlyList<string> CopyAttributes { get; set; } = DefaultCopyAttributes;

    /// <summary>The attributes a copy takes, as a set.</summary>
    public IReadOnlySet<string> Copied =>
        new HashSet<string>(CopyAttributes.Where(name => !string.IsNullOrWhiteSpace(name) && !IsNeverCopied(name.Trim())).Select(name => name.Trim()),
            StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether an attribute may never be copied, whatever the policy says.</summary>
    public static bool IsNeverCopied(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return NeverCopy.Contains(name) || name.StartsWith("pwm", StringComparison.OrdinalIgnoreCase) ||
               AdminAttributeRules.NeverRead.Contains(name) || AdminAttributeRules.NeverWrite.Contains(name) || AdminPolicy.NotForSecrets.Contains(name);
    }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (CopyAttributes.FirstOrDefault(name => name is not null && IsNeverCopied(name.Trim())) is { } identity)
        {
            yield return new ValidationResult(
                $"{identity.Trim()} can't be copied: it identifies one person or account, holds a secret, or is kept by Active Directory itself.",
                [nameof(CopyAttributes)]);
        }
    }
}
