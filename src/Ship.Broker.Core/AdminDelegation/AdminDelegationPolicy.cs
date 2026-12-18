using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// The <c>AdminDelegation</c> section of the broker policy: what the directory admin console's Delegate control wizard may
/// do. It adds and removes permissions on OUs as the signed-in admin, so Active Directory's own permissions still decide
/// (the admin needs to be allowed to change the OU's permissions); these settings only narrow it. The Permissions tab
/// (reading permissions, and the effective access estimate) doesn't depend on this section.
/// </summary>
/// <example>
/// <code>
/// "AdminDelegation": {
///   "AllowDelegation": true,
///   "AllowCustomPermissions": true,
///   "AllowBroadTrustees": false,
///   "MaxEntriesPerChange": 100
/// }
/// </code>
/// </example>
[SettingsSection("Delegation", Description = "What the directory admin console's Delegate control wizard may do when admins give others permissions on an OU. Everything runs with the admin's own Active Directory permissions.", Order = 14)]
public sealed class AdminDelegationPolicy
{
    public const string SectionName = "AdminDelegation";

    /// <summary>Offers Delegate control on OUs, and taking back the permissions it adds. Default: on.</summary>
    [Display(Name = "Delegate control on OUs", Description = "Lets admins give users and groups permissions on an OU (for example resetting passwords), and take back permissions given that way. It always needs a recent sign-in.", Order = 10)]
    public bool AllowDelegation { get; set; } = true;

    /// <summary>
    /// Lets admins pick custom permissions (rights on attributes, extended rights, creating and deleting objects) as well as
    /// the common tasks. Default: on.
    /// </summary>
    [Display(Name = "Custom permissions", Description = "Lets admins choose their own permissions as well as the common tasks: reading and writing attributes, extended rights, creating and deleting objects. Risky ones (full control, changing permissions) are shown with a warning.", Order = 20)]
    public bool AllowCustomPermissions { get; set; } = true;

    /// <summary>
    /// Lets admins give permissions to Everyone, Authenticated Users, Domain Users, Domain Computers and the like, after a
    /// strong warning. Default: on.
    /// </summary>
    [Display(Name = "Groups that hold everyone", Description = "Lets admins give permissions to Everyone, Authenticated Users, Domain Users and similar groups, after a strong warning. Turn it off to refuse those always.", Order = 30)]
    public bool AllowBroadTrustees { get; set; } = true;

    /// <summary>The most permission entries one change may add or remove. Default: 100.</summary>
    [Display(Name = "Most entries per change", Description = "How many permission entries one delegation may add, or one removal take away.", Order = 40)]
    [Range(1, 200)]
    public int MaxEntriesPerChange { get; set; } = 100;
}
