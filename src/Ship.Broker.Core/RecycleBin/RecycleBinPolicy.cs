using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.RecycleBin;

/// <summary>
/// The <c>RecycleBin</c> section of the broker policy: what the directory admin console's Deleted objects page may do.
/// Active Directory's own permissions still decide for each admin; these settings only narrow them. SHIP never turns the
/// Recycle Bin on.
/// </summary>
/// <example>
/// <code>
/// "RecycleBin": {
///   "AllowRestore": true,
///   "MaxScanned": 2000
/// }
/// </code>
/// </example>
[SettingsSection("AD Recycle Bin", Description = "Deleted objects in the directory admin console: finding them and restoring them from the AD Recycle Bin. Active Directory's own permissions still apply, and SHIP never turns the Recycle Bin on.", Order = 14)]
public sealed class RecycleBinPolicy
{
    public const string SectionName = "RecycleBin";

    /// <summary>Lets admins restore deleted users, groups, computers, contacts and OUs. Default: on.</summary>
    [Display(Name = "Restore deleted objects", Description = "Lets admins restore deleted users, groups, computers, contacts and OUs, where they were or into another OU. Turned off, admins can still see what's deleted.", Order = 10)]
    public bool AllowRestore { get; set; } = true;

    /// <summary>The most deleted objects one search looks at. Default: 2000.</summary>
    [Display(Name = "Most deleted objects looked at", Description = "How many deleted objects one search looks at. A search that finds more asks to be narrowed down.", Order = 20)]
    [Range(100, 10000)]
    public int MaxScanned { get; set; } = 2000;
}
