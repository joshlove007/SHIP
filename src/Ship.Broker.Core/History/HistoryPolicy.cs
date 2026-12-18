using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.History;

/// <summary>
/// The <c>History</c> section of the broker policy (<c>policy.json</c> on the DC): the History tab on object pages
/// (Active Directory's replication metadata, read as the admin) and the Activity page (SHIP's own events, read by the broker
/// from the domain controller's Application log). Both are for members of the admin group only.
/// </summary>
/// <example>
/// <code>
/// "History": {
///   "AttributeHistory": true,
///   "Activity": true,
///   "MaxEventsScanned": 5000,
///   "ActivityDays": 90
/// }
/// </code>
/// </example>
[SettingsSection("History and activity", Description = "When each attribute of an object changed, and what SHIP itself did. Only members of the admin group see either.", Order = 15)]
public sealed class HistoryPolicy
{
    public const string SectionName = "History";

    /// <summary>
    /// Shows the History tab on object pages: when each attribute last changed, on which domain controller and how often, and
    /// which group members were added or removed, from Active Directory's replication metadata, read as the admin. Default: on.
    /// </summary>
    [Display(Name = "Attribute history", Description = "The History tab on object pages: when each attribute last changed, on which domain controller and how often, and which group members were added or removed. Read from Active Directory's replication metadata with the admin's own permissions. Values of secrets are never shown, only that they changed.", Order = 10)]
    public bool AttributeHistory { get; set; } = true;

    /// <summary>
    /// Shows the Activity page and the "SHIP activity" list on object pages: SHIP's own events, which the broker reads from
    /// the Application log on the domain controller. Every time someone looks is recorded too. Default: on.
    /// </summary>
    [Display(Name = "Activity log", Description = "The Activity page and the SHIP activity list on object pages: what SHIP did, read by the broker from the domain controller's event log. Every look at it is recorded too.", GroupName = "Activity", Order = 20)]
    public bool Activity { get; set; } = true;

    /// <summary>
    /// The most events one look at the activity log reads (newest first) before filtering by who and what. When more match the
    /// time, event ID and outcome filters, the results say so. Default: 5,000.
    /// </summary>
    [Display(Name = "Most events read per search", Description = "Newest first, before filtering by who and what. When more match, the results say so and ask for a narrower time range.", GroupName = "Activity", Order = 30)]
    [Range(500, 20000, ErrorMessage = "Choose between 500 and 20,000.")]
    public int MaxEventsScanned { get; set; } = 5000;

    /// <summary>How many days back the activity log can be searched. Windows may have overwritten older events anyway. Default: 90.</summary>
    [Display(Name = "Days of activity to search", Description = "How far back the Activity page may look. Windows keeps only as much of the Application log as its size allows, so older events may be gone anyway.", GroupName = "Activity", Order = 40)]
    [Range(1, 3650, ErrorMessage = "Choose between 1 and 3,650 days.")]
    public int ActivityDays { get; set; } = 90;
}
