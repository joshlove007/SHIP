namespace Ship.Channel;

/// <summary>
/// History in the directory admin console: when each attribute of an object last changed (Active Directory's replication
/// metadata, read as the admin), and SHIP's own activity log (the broker's events in the domain controller's Application
/// log, read by the broker). Both need the admin's session; neither ever returns a secret value.
/// </summary>
public static class AdminHistoryOperations
{
    /// <summary>
    /// <see cref="AdminObjectRequest"/> → <see cref="AdminAttributeHistory"/>: per attribute, when it last changed, on which
    /// domain controller and how often, and for linked attributes (member, manager, ...) each value added or removed. Values
    /// of secret attributes are never shown, only that they changed.
    /// </summary>
    public const string Attributes = "admin.history.attributes";

    /// <summary><see cref="AdminActivityRequest"/> → <see cref="AdminActivityPage"/>: one page of SHIP's own events. Audited.</summary>
    public const string Activity = "admin.activity.search";

    /// <summary>
    /// <see cref="AdminActivityRequest"/> → <see cref="AdminActivityPage"/> with every match (at most
    /// <see cref="AdminActivityRequest.MaxExportRows"/>), for a CSV download. Audited as an export.
    /// </summary>
    public const string ExportActivity = "admin.activity.export";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values for attribute history and the activity log.</summary>
public static class AdminHistoryErrorCodes
{
    /// <summary>The broker policy turns attribute history off.</summary>
    public const string HistoryDisabled = "admin_history_disabled";

    /// <summary>Attribute history needs Active Directory's replication metadata, which this connection can't read (direct LDAP mode).</summary>
    public const string HistoryUnavailable = "admin_history_unavailable";

    /// <summary>The broker policy turns the activity log off.</summary>
    public const string ActivityDisabled = "admin_activity_disabled";

    /// <summary>There is no activity log to read here (direct LDAP mode keeps none the portal can browse).</summary>
    public const string ActivityUnavailable = "admin_activity_unavailable";

    /// <summary>A filter isn't one the broker accepts (a time range too long ago, an unknown feature, ...). The message says which.</summary>
    public const string InvalidFilter = "admin_activity_invalid_filter";

    /// <summary>The broker couldn't read its own event log. Its event log says why.</summary>
    public const string LogUnreadable = "admin_activity_unreadable";
}

/// <summary>What changed about an attribute, as far as SHIP shows it.</summary>
public enum AdminAttributeChangeKind
{
    /// <summary>An ordinary attribute: the All attributes tab shows its value.</summary>
    Value,

    /// <summary>A secret (a LAPS password, security answers, an authenticator key, ...): only that it changed, never the value.</summary>
    Secret,

    /// <summary>The password (unicodePwd and the attributes Active Directory keeps with it): when it was last set.</summary>
    Password,
}

/// <summary>When one attribute last changed, from msDS-ReplAttributeMetaData.</summary>
/// <param name="Version">How many times it was written since the object was created (the replication version).</param>
/// <param name="Server">The domain controller the last change was made on, when Active Directory still knows it.</param>
/// <param name="ServerInvocationId">That domain controller's database (invocation) ID, also for one that no longer exists.</param>
public sealed record AdminAttributeChange(string Attribute, AdminAttributeChangeKind Kind, DateTimeOffset? Changed, long Version, string? Server, Guid? ServerInvocationId);

/// <summary>One value of a linked attribute (member, manager, ...), from msDS-ReplValueMetaData.</summary>
/// <param name="Value">The linked object; null for an attribute whose values SHIP never shows.</param>
/// <param name="Removed">The value was removed; Active Directory keeps that for the tombstone lifetime.</param>
/// <param name="Added">When the value was first added.</param>
/// <param name="RemovedAt">When it was removed, if it was.</param>
/// <param name="Changed">When it last changed (added again, or removed).</param>
/// <param name="Version">How many times it was added or removed.</param>
public sealed record AdminValueChange(
    string Attribute,
    AdminObjectLink? Value,
    bool Removed,
    DateTimeOffset? Added,
    DateTimeOffset? RemovedAt,
    DateTimeOffset? Changed,
    long Version,
    string? Server,
    Guid? ServerInvocationId);

/// <summary>An object's attribute history.</summary>
/// <param name="ValuesTruncated">The object has more linked values than the broker reads; the oldest may be missing.</param>
/// <param name="Unreadable">Entries that weren't in the format Active Directory writes, left out (and logged).</param>
public sealed record AdminAttributeHistory(
    Guid Target,
    IReadOnlyList<AdminAttributeChange> Attributes,
    IReadOnlyList<AdminValueChange> Values,
    bool ValuesTruncated,
    int Unreadable);

/// <summary>How an event ended, from its level in the event log.</summary>
public enum AdminActivityOutcome
{
    /// <summary>Information: something was done or looked at.</summary>
    Succeeded,

    /// <summary>Warning: something was refused, or only partly done.</summary>
    Refused,

    /// <summary>Error: something failed.</summary>
    Failed,
}

/// <summary>A range of event IDs, both ends included.</summary>
public sealed record AdminActivityRange(int First, int Last)
{
    public bool Contains(int eventId) => eventId >= First && eventId <= Last;
}

/// <summary>A part of SHIP and the event IDs it writes (docs/broker.md has the table).</summary>
public sealed record AdminActivityFeature(string Key, string Label, IReadOnlyList<AdminActivityRange> Ranges)
{
    public bool Contains(int eventId) => Ranges.Any(range => range.Contains(eventId));
}

/// <summary>The parts of SHIP the activity log can be filtered by. Every SHIP event ID is in exactly one.</summary>
public static class AdminActivityFeatures
{
    public const int FirstEventId = 1000;
    public const int LastEventId = 9999;

    public static IReadOnlyList<AdminActivityFeature> All { get; } =
    [
        new("signin", "Sign-in and passwords", [new(1000, 1099), new(1350, 1999)]),
        new("entra", "Sign in with Microsoft", [new(1100, 1199)]),
        new("authenticator", "Authenticator apps", [new(1200, 1299)]),
        new("password-rules", "Password rules", [new(1300, 1349)]),
        new("channel", "Portal connection", [new(2000, 2999)]),
        new("service", "Broker service and setup", [new(3000, 3999)]),
        new("registration", "Self-registration", [new(4000, 4999)]),
        new("profile", "Profile editing", [new(5000, 5999)]),
        new("recovery", "Forgotten passwords", [new(6000, 6199), new(6250, 6999)]),
        new("notifications", "Notifications", [new(6200, 6249)]),
        new("admin", "Directory admin console", [new(7000, 7199), new(7400, 7449), new(7600, 7639), new(7660, 7999)]),
        new("lifecycle", "Creating, copying, moving and deleting", [new(7200, 7299)]),
        new("secrets", "LAPS and BitLocker", [new(7300, 7349)]),
        new("queries", "Queries and bulk actions", [new(7350, 7399)]),
        new("recycle-bin", "AD Recycle Bin", [new(7450, 7479)]),
        new("password-policies", "Password policies", [new(7480, 7499)]),
        new("history", "History and activity", [new(7500, 7529)]),
        new("delegation", "Permissions and delegation", [new(7530, 7559)]),
        new("helpdesk", "Helpdesk", [new(7560, 7599)]),
        new("hygiene", "Stale accounts and reports", [new(7640, 7659)]),
        new("settings", "Settings", [new(8000, 8999)]),
        new("people", "People search", [new(9000, 9999)]),
    ];

    public static AdminActivityFeature? Find(string? key) =>
        All.FirstOrDefault(feature => string.Equals(feature.Key, key, StringComparison.Ordinal));

    public static AdminActivityFeature? Of(int eventId) => All.FirstOrDefault(feature => feature.Contains(eventId));
}

/// <summary>Payload of <see cref="AdminHistoryOperations.Activity"/> and <see cref="AdminHistoryOperations.ExportActivity"/>.</summary>
/// <param name="From">Events at or after this time; default <see cref="DefaultDays"/> before <paramref name="To"/>, or as far back as the broker looks when <paramref name="Target"/> is set.</param>
/// <param name="To">Events before this time; default now.</param>
/// <param name="Feature">An <see cref="AdminActivityFeature.Key"/>.</param>
/// <param name="FirstEventId">With <paramref name="LastEventId"/>: only event IDs in this range (both between 1000 and 9999).</param>
/// <param name="Actor">Part of the username (or the SID) of who did it.</param>
/// <param name="Target">An object's objectGUID or SID: events about it, or done by it.</param>
/// <param name="Text">Words the event's text contains.</param>
/// <param name="Through">
/// The newest event record to include: <see cref="AdminActivityPage.Through"/> from the first page, so the following pages
/// hold the same events however many were logged since (each search logs one itself). Those pages also repeat the first
/// page's <see cref="AdminActivityPage.From"/> and <see cref="AdminActivityPage.To"/>; a start that has since slipped past
/// what the broker looks back at is moved up rather than refused.
/// </param>
public sealed record AdminActivityRequest(
    SessionRequest Session,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null,
    string? Feature = null,
    int? FirstEventId = null,
    int? LastEventId = null,
    AdminActivityOutcome? Outcome = null,
    string? Actor = null,
    string? Target = null,
    string? Text = null,
    int Page = 0,
    int PageSize = AdminActivityRequest.DefaultPageSize,
    long? Through = null)
{
    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 100;
    public const int MaxTextLength = 128;
    public const int DefaultDays = 7;

    /// <summary>The most events one export holds.</summary>
    public const int MaxExportRows = 5000;
}

/// <summary>One of SHIP's events.</summary>
/// <param name="RecordId">The event's record number in the Application log.</param>
/// <param name="Feature">The <see cref="AdminActivityFeature.Key"/> its ID belongs to.</param>
/// <param name="Operation">The broker operation that was running, when the event says.</param>
/// <param name="Actor">Who did it (a username), when the event says.</param>
/// <param name="Objects">objectGUIDs and SIDs of the objects the request was about.</param>
/// <param name="Message">What happened, as written to the event log (without error details).</param>
public sealed record AdminActivityEvent(
    long RecordId,
    DateTimeOffset Time,
    int EventId,
    string? Feature,
    AdminActivityOutcome Outcome,
    string? Operation,
    string? Actor,
    string? ActorSid,
    IReadOnlyList<string> Objects,
    string Message);

/// <summary>A page of events, newest first.</summary>
/// <param name="Truncated">More events matched the time, ID and outcome filters than the broker looks at; narrow them down.</param>
/// <param name="Total">How many matched in all; null when <paramref name="Truncated"/>.</param>
/// <param name="From">The time range the broker used.</param>
/// <param name="MaxDays">How far back the broker looks at most.</param>
/// <param name="Target">The object filtered on, as the admin can see it.</param>
/// <param name="Through">The newest event record the search read; pass it as <see cref="AdminActivityRequest.Through"/> for the next pages.</param>
public sealed record AdminActivityPage(
    IReadOnlyList<AdminActivityEvent> Events,
    int Page,
    int PageSize,
    bool HasMore,
    bool Truncated,
    int? Total,
    DateTimeOffset From,
    DateTimeOffset To,
    int MaxDays,
    AdminObjectSummary? Target = null,
    long? Through = null);
