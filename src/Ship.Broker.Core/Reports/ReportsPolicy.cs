using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Reports;

/// <summary>
/// The <c>Reports</c> section of the broker policy: the read-only Reports page in the admin console (enrollment in recovery
/// and sign-in methods, how SHIP was used lately, passwords about to expire and stale accounts). Admins only, over what they
/// can read.
/// </summary>
/// <example>
/// <code>
/// "Reports": {
///   "Enabled": true,
///   "MaxUsers": 2000,
///   "MaxEventsScanned": 50000
/// }
/// </code>
/// </example>
[SettingsSection("Reports", Description = "The Reports page in the directory admin console: who has set up which methods, how SHIP was used lately, passwords about to expire and stale accounts. Read only.", Order = 21)]
public sealed class ReportsPolicy
{
    public const string SectionName = "Reports";

    /// <summary>Shows the Reports page. Default: on.</summary>
    [Display(Name = "Turn on reports", Order = 10)]
    public bool Enabled { get; set; } = true;

    /// <summary>The most users the enrollment report looks at. Default: 2,000.</summary>
    [Display(Name = "Most users in the enrollment report", Description = "It checks each user's methods, so a larger number takes longer. When more match, the report says so; choose an OU or a group to narrow it down.", Order = 20)]
    [Range(100, 20000)]
    public int MaxUsers { get; set; } = 2000;

    /// <summary>The most events the usage report reads from SHIP's activity log. Default: 50,000.</summary>
    [Display(Name = "Most events in the usage report", Description = "Read from SHIP's activity log, newest first. When more match, the oldest days are incomplete and the report says so.", Order = 30)]
    [Range(1000, 200000)]
    public int MaxEventsScanned { get; set; } = 50000;
}
