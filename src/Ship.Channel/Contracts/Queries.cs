namespace Ship.Channel;

/// <summary>
/// Saved queries and bulk actions in the directory admin console. Like <see cref="AdminOperations"/>, every call takes the
/// admin's session and runs as the admin (S4U). The portal names a query by its ID (a built-in one, or a saved one's GUID)
/// or sends a definition made of allow-listed parts; it never sends an LDAP filter. Objects are named by objectGUID only.
/// </summary>
public static class AdminQueryOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="AdminQueryCatalog"/>: the built-in queries, saved queries and what the builder offers.</summary>
    public const string Catalog = "admin.queries.catalog";

    /// <summary>
    /// <see cref="AdminQueryRunRequest"/> → <see cref="AdminQueryResult"/>: one page of results. With
    /// <see cref="AdminQueryRunRequest.All"/>, for selecting them all: every object (up to the most a bulk action changes)
    /// without the query's own columns.
    /// </summary>
    public const string Run = "admin.queries.run";

    /// <summary>
    /// <see cref="AdminQueryRunRequest"/> → <see cref="AdminQueryExportPage"/>: every result, for a CSV download, in parts
    /// small enough for one channel message each; <see cref="ExportNext"/> fetches the rest.
    /// </summary>
    public const string Export = "admin.queries.export";

    /// <summary><see cref="AdminQueryExportNextRequest"/> → <see cref="AdminQueryExportPage"/>: the next part of an export.</summary>
    public const string ExportNext = "admin.queries.export.next";

    /// <summary><see cref="AdminQueryGetRequest"/> → <see cref="AdminSavedQuery"/>: one saved query with its definition.</summary>
    public const string Get = "admin.queries.get";

    /// <summary><see cref="AdminQuerySaveRequest"/> → <see cref="AdminSavedQuery"/>.</summary>
    public const string Save = "admin.queries.save";

    /// <summary><see cref="AdminQueryDeleteRequest"/> → <see cref="AdminQueryCatalog"/>.</summary>
    public const string Delete = "admin.queries.delete";

    /// <summary>
    /// <see cref="AdminBulkPreviewRequest"/> → <see cref="AdminBulkPlan"/>: what a bulk action would change on each object and
    /// what it would skip, without changing anything. Always needs a recent sign-in.
    /// </summary>
    public const string BulkPreview = "admin.bulk.preview";

    /// <summary>
    /// <see cref="AdminBulkApplyRequest"/> → <see cref="AdminBulkApplyResult"/>: applies a previewed plan to some of its objects.
    /// Every object is checked again first. Always needs a recent sign-in.
    /// </summary>
    public const string BulkApply = "admin.bulk.apply";

    /// <summary><see cref="AdminBulkFinishRequest"/> → <see cref="AdminBulkSummary"/>: stops a plan before all of it was applied.</summary>
    public const string BulkFinish = "admin.bulk.finish";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to queries and bulk actions; the admin console's own come from <see cref="AdminErrorCodes"/>.</summary>
public static class AdminQueryErrorCodes
{
    /// <summary>Queries are turned off in the broker policy.</summary>
    public const string QueriesDisabled = "admin_queries_disabled";

    /// <summary>Bulk actions are turned off in the broker policy.</summary>
    public const string BulkDisabled = "admin_bulk_disabled";

    /// <summary>No such query, or a saved query this admin can't see.</summary>
    public const string UnknownQuery = "admin_query_unknown";

    /// <summary>The query or one of its values can't be used. The message says which.</summary>
    public const string InvalidQuery = "admin_query_invalid";

    /// <summary>Saved queries can't be read or written on the broker right now.</summary>
    public const string StoreUnavailable = "admin_query_store_unavailable";

    /// <summary>Too many saved queries.</summary>
    public const string LimitReached = "admin_query_limit";

    /// <summary>More objects than a bulk action may change at once.</summary>
    public const string TooManyObjects = "admin_bulk_too_many";

    /// <summary>The bulk plan is gone (finished, expired, or started by another admin). Preview again.</summary>
    public const string PlanExpired = "admin_bulk_plan_expired";

    /// <summary>Too many bulk plans are open on the broker; finish one or wait a few minutes.</summary>
    public const string TooManyPlans = "admin_bulk_too_many_plans";

    /// <summary>The bulk action can't be used here (for example LAPS isn't available).</summary>
    public const string ActionUnavailable = "admin_bulk_action_unavailable";

    /// <summary>The rest of an export is gone (finished, expired, or another admin's). Download it again.</summary>
    public const string ExportExpired = "admin_query_export_expired";
}

/// <summary>Which objects a query looks for.</summary>
public enum AdminQueryObjectKind
{
    Users,
    Computers,
    Groups,
    Contacts,
}

public enum AdminQueryMatch
{
    /// <summary>Every condition (or group) must match.</summary>
    All,

    /// <summary>At least one must match.</summary>
    Any,
}

/// <summary>How a condition compares. Which ones an attribute takes is listed in <see cref="AdminQueryField.Operators"/>.</summary>
public enum AdminQueryOperator
{
    Is,
    IsNot,
    Contains,
    StartsWith,
    EndsWith,

    /// <summary>The attribute has a value.</summary>
    Present,

    /// <summary>The attribute has no value.</summary>
    NotPresent,

    /// <summary>A number at least this large.</summary>
    AtLeast,

    /// <summary>A number at most this large.</summary>
    AtMost,

    /// <summary>A time more than this many days ago.</summary>
    OlderThanDays,

    /// <summary>A time within the last this many days.</summary>
    NewerThanDays,

    /// <summary>A named flag (one of <see cref="AdminQueryField.Choices"/>) is set.</summary>
    FlagSet,

    /// <summary>A named flag is not set.</summary>
    FlagNotSet,

    /// <summary>A direct member of the group whose objectGUID is the value.</summary>
    MemberOf,

    /// <summary>Not a direct member of the group whose objectGUID is the value.</summary>
    NotMemberOf,

    /// <summary>A member of the group whose objectGUID is the value, directly or through nested groups.</summary>
    MemberOfNested,
}

/// <summary>What kind of value a builder attribute takes.</summary>
public enum AdminQueryValueType
{
    Text,
    Number,

    /// <summary>A point in time, compared as a number of days ago.</summary>
    Days,

    /// <summary>Named flags; the value is one of the choices.</summary>
    Flag,

    /// <summary>A group, by objectGUID.</summary>
    Group,

    /// <summary>A link to another object; only whether it's set can be asked.</summary>
    Link,
}

public enum AdminQueryParameterType
{
    /// <summary>A whole number of days.</summary>
    Days,
    Text,
}

public enum AdminQueryColumnType
{
    Text,

    /// <summary>A point in time, sent as ISO 8601 text.</summary>
    Date,
}

/// <summary>One condition of a custom query: an allow-listed attribute, an operator and a value.</summary>
public sealed record AdminQueryCondition(string Attribute, AdminQueryOperator Operator, string? Value = null);

/// <summary>Conditions combined with <see cref="Match"/>.</summary>
public sealed record AdminQueryGroup(AdminQueryMatch Match, IReadOnlyList<AdminQueryCondition> Conditions);

/// <summary>
/// A query built in the console: the kind of object, and groups of conditions combined with <see cref="Match"/>. The broker
/// turns it into an LDAP filter itself, escaping every value.
/// </summary>
public sealed record AdminCustomQuery(AdminQueryObjectKind Kind, AdminQueryMatch Match, IReadOnlyList<AdminQueryGroup> Groups)
{
    public const int MaxGroups = 10;
    public const int MaxConditions = 10;
    public const int MaxValueLength = 256;
}

/// <summary>A named value an attribute of type <see cref="AdminQueryValueType.Flag"/> can be compared with.</summary>
public sealed record AdminQueryChoice(string Value, string Label);

/// <summary>An attribute the query builder offers, with the operators it takes and the kinds of object it applies to.</summary>
public sealed record AdminQueryField(
    string Name,
    string Label,
    AdminQueryValueType Type,
    IReadOnlyList<AdminQueryOperator> Operators,
    IReadOnlyList<AdminQueryObjectKind> Kinds,
    IReadOnlyList<AdminQueryChoice>? Choices = null);

/// <summary>A value a built-in query asks for, such as a number of days.</summary>
/// <param name="Min">The smallest number, or the shortest text.</param>
/// <param name="Max">The largest number, or the longest text.</param>
public sealed record AdminQueryParameter(string Name, string Label, AdminQueryParameterType Type, string Default, int Min, int Max, string? Help = null);

public sealed record AdminQueryColumn(string Label, AdminQueryColumnType Type);

/// <summary>A built-in query, with why it matters.</summary>
/// <param name="Kind">The kind of objects it finds; null when it finds several kinds.</param>
/// <param name="Unavailable">Why it can't be run here (it needs an attribute the broker policy hides); null when it can.</param>
public sealed record AdminQueryDefinition(
    string Id,
    string Name,
    string Category,
    string Explanation,
    AdminQueryObjectKind? Kind,
    IReadOnlyList<AdminQueryParameter> Parameters,
    IReadOnlyList<AdminQueryColumn> Columns,
    string? Unavailable = null);

/// <summary>A query an admin saved: their own, or shared with every admin.</summary>
/// <param name="Owner">The username of the admin who saved it.</param>
/// <param name="IsMine">Whether the signed-in admin saved it (only they can make a shared query personal again).</param>
/// <param name="Definition">
/// What it looks for; null in <see cref="AdminQueryCatalog"/>, which lists up to 250 saved queries and must stay within one
/// channel message. <see cref="AdminQueryOperations.Get"/> returns it.
/// </param>
public sealed record AdminSavedQuery(
    Guid Id,
    string Name,
    string? Description,
    bool Shared,
    string Owner,
    bool IsMine,
    AdminCustomQuery? Definition,
    DateTimeOffset Updated);

/// <summary>Payload of <see cref="AdminQueryOperations.Get"/>.</summary>
public sealed record AdminQueryGetRequest(SessionRequest Session, Guid Id);

/// <summary>What bulk actions may do here.</summary>
/// <param name="Attributes">Attributes the "Set an attribute" action may write.</param>
/// <param name="LapsAvailable">Whether "Expire the LAPS password" can be offered.</param>
public sealed record AdminBulkOptions(bool Enabled, int MaxObjects, IReadOnlyList<string> Attributes, bool LapsAvailable);

/// <param name="SavedError">Why saved queries couldn't be listed, when they couldn't.</param>
/// <param name="MaxResults">The most objects a query looks at.</param>
public sealed record AdminQueryCatalog(
    IReadOnlyList<AdminQueryDefinition> BuiltIn,
    IReadOnlyList<AdminSavedQuery> Saved,
    IReadOnlyList<AdminQueryField> Attributes,
    AdminBulkOptions Bulk,
    int MaxResults,
    string? SavedError = null);

/// <summary>
/// Payload of <see cref="AdminQueryOperations.Run"/> and <see cref="AdminQueryOperations.Export"/>. Exactly one of
/// <see cref="Query"/> (a built-in query's ID or a saved query's GUID) and <see cref="Custom"/> is set.
/// </summary>
/// <param name="Parameters">Values for a built-in query's parameters, by name; left out ones take their default.</param>
/// <param name="All">Every result instead of one page (for selecting them all); paging is then ignored.</param>
public sealed record AdminQueryRunRequest(
    SessionRequest Session,
    string? Query,
    IReadOnlyDictionary<string, string>? Parameters = null,
    AdminCustomQuery? Custom = null,
    int Page = 0,
    int PageSize = AdminQueryRunRequest.DefaultPageSize,
    bool All = false)
{
    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 100;
    public const int MaxParameters = 10;
    public const int MaxParameterLength = 256;
}

/// <summary>One object a query found, with the query's own columns.</summary>
/// <param name="Cells">One value per <see cref="AdminQueryResult.Columns"/> entry; dates as ISO 8601 text.</param>
public sealed record AdminQueryRow(AdminObjectSummary Item, IReadOnlyList<string?> Cells);

/// <param name="Total">How many objects matched (among the ones looked at).</param>
/// <param name="Truncated">More objects matched the search than the broker looks at; the results stop there.</param>
/// <param name="Unreadable">Objects that matched but were left out because their objectGUID couldn't be read.</param>
public sealed record AdminQueryResult(
    string Title,
    IReadOnlyList<AdminQueryColumn> Columns,
    IReadOnlyList<AdminQueryRow> Rows,
    int Page,
    int PageSize,
    int Total,
    bool Truncated,
    int Unreadable = 0);

/// <summary>
/// Part of an export: the query's title and columns, some of its rows in order, and <paramref name="Next"/> to ask for the
/// rest with (null on the last part).
/// </summary>
/// <param name="Total">How many rows the whole export has.</param>
public sealed record AdminQueryExportPage(
    string Title,
    IReadOnlyList<AdminQueryColumn> Columns,
    IReadOnlyList<AdminQueryRow> Rows,
    int Total,
    bool Truncated,
    Guid? Next,
    int Unreadable = 0);

/// <summary>Payload of <see cref="AdminQueryOperations.ExportNext"/>: the export's <see cref="AdminQueryExportPage.Next"/>.</summary>
public sealed record AdminQueryExportNextRequest(SessionRequest Session, Guid Export);

/// <summary>Payload of <see cref="AdminQueryOperations.Save"/>. Without <see cref="Id"/> it saves a new query.</summary>
public sealed record AdminQuerySaveRequest(SessionRequest Session, Guid? Id, string Name, string? Description, bool Shared, AdminCustomQuery Definition)
{
    public const int MaxNameLength = 80;
    public const int MaxDescriptionLength = 500;
}

public sealed record AdminQueryDeleteRequest(SessionRequest Session, Guid Id);

public enum AdminBulkAction
{
    Enable,
    Disable,
    Unlock,
    AddToGroup,
    RemoveFromGroup,
    Move,
    SetAttribute,

    /// <summary>Makes LAPS rotate a computer's password, like Expire now on its LAPS tab (<see cref="AdminBulkOptions.LapsAvailable"/>).</summary>
    ExpireLapsPassword,

    /// <summary>
    /// Adds <see cref="AdminBulkPreviewRequest.Value"/> to the end of the description, keeping what's there (the stale accounts
    /// page's "Add a note"). Needs description in the attributes bulk actions may set.
    /// </summary>
    AddNote,

    /// <summary>
    /// Deletes users and computers that hold nothing, following Delete's rules, and only while the AD Recycle Bin is on so each
    /// one can be restored (the stale accounts page).
    /// </summary>
    Delete,
}

/// <summary>Payload of <see cref="AdminQueryOperations.BulkPreview"/>.</summary>
/// <param name="Targets">The objects, by objectGUID.</param>
/// <param name="Group">For adding to and removing from a group: the group's objectGUID.</param>
/// <param name="Container">For moving: the OU or container's objectGUID.</param>
/// <param name="Attribute">For setting an attribute: its name, one of <see cref="AdminBulkOptions.Attributes"/>.</param>
/// <param name="Value">For setting an attribute: the new value; empty clears it. For adding a note: the note.</param>
public sealed record AdminBulkPreviewRequest(
    SessionRequest Session,
    AdminBulkAction Action,
    IReadOnlyList<string> Targets,
    string? Group = null,
    string? Container = null,
    string? Attribute = null,
    string? Value = null)
{
    public const int MaxTargets = 1000;
    public const int MaxValueLength = 1024;
    public const int MaxNoteLength = 200;

    public override string ToString() =>
        $"{nameof(AdminBulkPreviewRequest)} {{ Action = {Action}, Targets = {Targets?.Count ?? 0}, Group = {Group}, Container = {Container}, Attribute = {Attribute} }}";
}

public enum AdminBulkItemState
{
    /// <summary>It will change.</summary>
    Change,

    /// <summary>It's already that way.</summary>
    NoChange,

    /// <summary>SHIP won't change it; <see cref="AdminBulkItem.Detail"/> says why.</summary>
    Skip,
}

/// <param name="Detail">What changes, or why it's skipped.</param>
public sealed record AdminBulkItem(Guid Id, string Name, AdminObjectKind Kind, string Location, AdminBulkItemState State, string Detail);

/// <summary>A dry run: what the action would do to each object. Nothing has changed yet.</summary>
/// <param name="PlanId">Names the plan when applying it; null when nothing would change.</param>
/// <param name="Description">The action in words, such as "Add to Staff".</param>
public sealed record AdminBulkPlan(Guid? PlanId, AdminBulkAction Action, string Description, IReadOnlyList<AdminBulkItem> Items, DateTimeOffset? ExpiresAt);

/// <summary>Payload of <see cref="AdminQueryOperations.BulkApply"/>: some of the plan's objects (the ones it would change).</summary>
public sealed record AdminBulkApplyRequest(SessionRequest Session, Guid PlanId, IReadOnlyList<Guid> Targets)
{
    public const int MaxTargets = 50;
}

public enum AdminBulkOutcomeState
{
    Done,

    /// <summary>It was already that way when it came to it.</summary>
    NoChange,

    /// <summary>Checked again and refused (for example it became protected meanwhile).</summary>
    Skipped,
    Failed,
}

/// <param name="PartlyDone">Not done, but the object changed anyway: a group change SHIP couldn't take back (a removal not put back, an add not taken out again).</param>
public sealed record AdminBulkOutcome(Guid Id, string Name, AdminBulkOutcomeState State, string Message, string? ErrorCode = null, bool PartlyDone = false);

/// <param name="Remaining">How many of the plan's objects haven't been applied yet.</param>
/// <param name="Summary">Set when this was the last part of the plan.</param>
public sealed record AdminBulkApplyResult(IReadOnlyList<AdminBulkOutcome> Items, int Remaining, AdminBulkSummary? Summary = null);

public sealed record AdminBulkFinishRequest(SessionRequest Session, Guid PlanId);

/// <param name="NotRun">Objects the plan would have changed that weren't applied (it was stopped).</param>
public sealed record AdminBulkSummary(int Done, int NoChange, int Skipped, int Failed, int NotRun);
