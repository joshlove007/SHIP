using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// The <c>Queries</c> section of the broker policy (<c>policy.json</c> on the DC): saved queries and bulk actions in the
/// directory admin console. Both run as the signed-in admin, so Active Directory's own permissions still decide what each
/// admin can find and change; this only narrows it.
/// </summary>
/// <example>
/// <code>
/// "Queries": {
///   "Enabled": true,
///   "MaxResults": 5000,
///   "AllowBulkActions": true,
///   "MaxBulkObjects": 500,
///   "BulkAttributes": [ "description", "title", "department", "company", "physicalDeliveryOfficeName" ]
/// }
/// </code>
/// </example>
[SettingsSection("Queries and bulk actions", Description = "Saved queries and changes to many objects at once in the directory admin console. Everything runs with the signed-in admin's own Active Directory permissions.", Order = 13)]
public sealed class QueriesPolicy : IValidatableObject
{
    public const string SectionName = "Queries";

    /// <summary>
    /// Attributes a bulk action never sets, on top of what the attribute editor never writes: links, what signs an account in
    /// or could lock it out (a name, a group's type), and the recovery email, which would send many accounts' password resets elsewhere at once.
    /// </summary>
    private static readonly HashSet<string> NeverBulk = new(StringComparer.OrdinalIgnoreCase)
    {
        "member", "memberOf", "accountExpires", "userWorkstations", "logonHours", "lockoutTime", "pwdLastSet", "managedBy", "manager",
        "userPrincipalName", "homeDirectory", "homeDrive", "profilePath", Ship.Channel.ProfileAttributes.RecoveryEmail,
        // What Admin:Group finds the admin group by, and whether a group counts in a token at all.
        "sAMAccountName", "groupType",
    };

    /// <summary>Shows the Queries page in the admin console. Default: on.</summary>
    [Display(Name = "Turn on queries", Description = "Shows the Queries page in the directory admin console: built-in queries such as locked-out or inactive users, and queries admins save.", Order = 10)]
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// The most objects one query looks at. When more match, the results say so and stop there, and the admin is asked to
    /// narrow the query down. Default: 5,000.
    /// </summary>
    [Display(Name = "Most objects a query looks at", Description = "When more match, the results stop there and say so.", Order = 20)]
    [Range(100, 20000)]
    public int MaxResults { get; set; } = 5000;

    /// <summary>
    /// Lets admins change many objects at once from query results (enable, disable, unlock, group membership, move, set an
    /// attribute), always after a preview and with a recent sign-in. Default: on.
    /// </summary>
    [Display(Name = "Allow bulk actions", Description = "Change many objects at once from query results, always after a preview of what changes and with a recent sign-in.", GroupName = "Bulk actions", Order = 30)]
    public bool AllowBulkActions { get; set; } = true;

    /// <summary>The most objects one bulk action changes. Default: 500.</summary>
    [Display(Name = "Most objects per bulk action", GroupName = "Bulk actions", Order = 40)]
    [Range(1, 1000)]
    public int MaxBulkObjects { get; set; } = 500;

    /// <summary>
    /// Attributes (lDAPDisplayName) the "Set an attribute" bulk action may write, as text. The All attributes tab's rules
    /// apply too (read-only and hidden attributes, permissions). Default: description, title, department, company and office.
    /// </summary>
    [Display(Name = "Attributes bulk actions may set", Description = "Text attributes only. Attributes that change how an account signs in (sign-in name, account flags, delegation, service principal names, logon hours and the like) and the recovery email can't be listed.", GroupName = "Bulk actions", Order = 50)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(50)]
    public IReadOnlyList<string> BulkAttributes { get; set; } = ["description", "title", "department", "company", "physicalDeliveryOfficeName"];

    /// <summary><see cref="BulkAttributes"/>, trimmed and without duplicates.</summary>
    public IReadOnlyList<string> BulkAttributeNames =>
        [.. BulkAttributes.Where(name => !string.IsNullOrWhiteSpace(name)).Select(name => name.Trim()).Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>Whether bulk actions may set <paramref name="attribute"/> at all, whatever the list says.</summary>
    public static bool MayBulkSet(string attribute) =>
        !NeverBulk.Contains(attribute) && !AdminAttributeRules.NeverWrite.Contains(attribute) && !AdminAttributeRules.NeverRead.Contains(attribute) &&
        // The mobile number needs a recent sign-in, which every bulk request has, so it may still be set in bulk.
        (!AdminAttributeRules.NeedRecentSignIn.Contains(attribute) || string.Equals(attribute, ProfileAttributes.Mobile, StringComparison.OrdinalIgnoreCase)) &&
        !AdminPolicy.NotForSecrets.Contains(attribute);

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (BulkAttributes.FirstOrDefault(name => !MayBulkSet(name?.Trim() ?? string.Empty)) is { } refused)
        {
            yield return new ValidationResult(
                $"{refused.Trim()} can't be set by bulk actions: SHIP never writes it, or it changes how accounts sign in. Use the All attributes tab for it.",
                [nameof(BulkAttributes)]);
        }
    }
}
