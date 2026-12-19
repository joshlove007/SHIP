namespace Ship.Channel;

/// <summary>
/// Exporting lists and query results as CSV or LDIF, and importing CSV files that create users or change existing objects, in
/// the directory admin console. Like the rest of the console every call takes the admin's session and runs as the admin
/// (S4U). An import always starts with a preview (a dry run), and applying needs that preview's plan, from the same admin.
/// </summary>
public static class AdminImportExportOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="AdminImportExportOptions"/>: what export and import offer on this broker.</summary>
    public const string Options = "admin.importExport.options";

    /// <summary>
    /// <see cref="AdminExportRequest"/> → <see cref="AdminExportPage"/>: the first part of an export. The rest comes from
    /// <see cref="ExportNext"/>, for the admin who started it, within a few minutes.
    /// </summary>
    public const string Export = "admin.export.start";

    /// <summary><see cref="AdminExportNextRequest"/> → <see cref="AdminExportPage"/>.</summary>
    public const string ExportNext = "admin.export.next";

    /// <summary>
    /// <see cref="AdminImportPreviewRequest"/> → <see cref="AdminImportPlan"/>: what each row would do, read and checked as
    /// the admin. Nothing changes. Needs a recent sign-in.
    /// </summary>
    public const string Preview = "admin.import.preview";

    /// <summary>
    /// <see cref="AdminImportApplyRequest"/> → <see cref="AdminImportApplyResult"/>: applies some rows of a previewed plan,
    /// each checked again first. Needs a recent sign-in.
    /// </summary>
    public const string Apply = "admin.import.apply";

    /// <summary><see cref="AdminImportFinishRequest"/> → <see cref="AdminImportSummary"/>: stops a plan before every row was applied.</summary>
    public const string Finish = "admin.import.finish";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values for import and export. The console's own codes (<see cref="AdminErrorCodes"/>) apply too.</summary>
public static class AdminImportExportErrorCodes
{
    /// <summary>Import and export are turned off in the broker policy.</summary>
    public const string Disabled = "admin_import_export_disabled";

    /// <summary>An attribute can't be exported or imported (a secret, hidden, read-only, not allowed). The message says which.</summary>
    public const string AttributeRefused = "admin_import_attribute_refused";

    /// <summary>More rows than <see cref="AdminImportExportOptions.MaxRows"/>.</summary>
    public const string TooManyRows = "admin_import_too_many_rows";

    /// <summary>This kind of object isn't allowed for import and export on this broker.</summary>
    public const string KindNotAllowed = "admin_import_kind_not_allowed";

    /// <summary>The preview expired, was already applied or was stopped. Preview again.</summary>
    public const string PlanExpired = "admin_import_plan_expired";

    /// <summary>Too many previews wait to be applied on the broker.</summary>
    public const string TooManyPlans = "admin_import_too_many_plans";

    /// <summary>The rest of an export is gone (finished, expired or someone else's).</summary>
    public const string ExportExpired = "admin_export_expired";

    /// <summary>The import's settings don't work (no container, a template that can't be used, a password column that isn't allowed).</summary>
    public const string InvalidOptions = "admin_import_invalid_options";
}

/// <summary>What export and import offer on this broker.</summary>
/// <param name="ObjectKinds">The kinds of object export and import cover.</param>
/// <param name="ImportAttributes">Attributes an import may set, besides a new user's names.</param>
/// <param name="MaxRows">The most rows one import may have.</param>
/// <param name="MaxExportRows">The most objects one export holds.</param>
/// <param name="AllowPasswordColumn">Whether new users may get their password from the file instead of a generated one.</param>
public sealed record AdminImportExportOptions(
    bool Enabled,
    IReadOnlyList<AdminObjectKind> ObjectKinds,
    IReadOnlyList<string> ImportAttributes,
    int MaxRows,
    int MaxExportRows,
    bool AllowPasswordColumn);

public enum AdminExportFormat
{
    Csv,
    Ldif,
}

/// <summary>
/// Payload of <see cref="AdminImportExportOperations.Export"/>. The objects come from a list (<see cref="List"/>, with its
/// search text) or from a query (<see cref="Query"/> with its parameters, or a builder definition in <see cref="Custom"/>);
/// exactly one of them.
/// </summary>
/// <param name="Attributes">lDAPDisplayNames to export, in order. Secrets and hidden attributes are refused.</param>
/// <param name="Format">How the portal will write the file; recorded in the audit event.</param>
public sealed record AdminExportRequest(
    SessionRequest Session,
    IReadOnlyList<string> Attributes,
    AdminExportFormat Format,
    AdminObjectFilter? List = null,
    string? Search = null,
    string? Query = null,
    IReadOnlyDictionary<string, string>? Parameters = null,
    AdminCustomQuery? Custom = null)
{
    public const int MaxAttributes = 60;
    public const int MaxSearchLength = 128;
}

/// <summary>Payload of <see cref="AdminImportExportOperations.ExportNext"/>.</summary>
public sealed record AdminExportNextRequest(SessionRequest Session, Guid Export);

/// <summary>One part of an export.</summary>
/// <param name="Attributes">The exported attributes, as the schema names them, in the order asked for.</param>
/// <param name="Total">Every object in the export (all parts).</param>
/// <param name="Truncated">More objects matched than an export holds, so the export stops there.</param>
/// <param name="LeftOut">Objects that matched but aren't in it: their objectGUID couldn't be read, or their kind isn't allowed.</param>
/// <param name="Partial">Some values were cut short (an attribute with more values than SHIP reads, or an object too large to send whole).</param>
/// <param name="Next">Fetch the next part with this; null on the last part.</param>
public sealed record AdminExportPage(
    string Title,
    IReadOnlyList<string> Attributes,
    IReadOnlyList<AdminExportRow> Rows,
    int Total,
    bool Truncated,
    int LeftOut,
    bool Partial,
    Guid? Next);

/// <summary>One exported object: its values for each attribute, in <see cref="AdminExportPage.Attributes"/> order.</summary>
public sealed record AdminExportRow(Guid Id, AdminObjectKind Kind, string DistinguishedName, IReadOnlyList<AdminExportValues> Values);

/// <summary>
/// An attribute's values for one object. <see cref="Text"/> is how a spreadsheet shows them (a GUID or SID written out, a DN
/// without its extended parts); <see cref="Base64"/>, for binary attributes only, is the bytes as stored, for LDIF.
/// </summary>
public sealed record AdminExportValues(IReadOnlyList<string> Text, IReadOnlyList<string>? Base64 = null, bool Partial = false)
{
    public static AdminExportValues None { get; } = new([]);
}

/// <summary>What an import does.</summary>
public enum AdminImportMode
{
    /// <summary>Each row is a new user, created like the New user wizard does it.</summary>
    CreateUsers,

    /// <summary>Each row names an existing object and the values it gets.</summary>
    Update,
}

/// <summary>How an update row names its object.</summary>
public enum AdminImportMatch
{
    SamAccountName,
    UserPrincipalName,
    ObjectGuid,
}

/// <summary>
/// One row of the file, as the admin mapped it. <see cref="Values"/> holds attribute values by lDAPDisplayName; for new users
/// their names too (givenName, sn, initials, displayName, sAMAccountName, userPrincipalName, mail, description, cn).
/// </summary>
/// <param name="Line">The row's line number in the file, which names it in the preview and the results.</param>
/// <param name="Key">For <see cref="AdminImportMode.Update"/>: the value that names the object (<see cref="AdminImportMatch"/>).</param>
/// <param name="AddToGroups">Groups to join, by sAMAccountName or objectGUID.</param>
/// <param name="RemoveFromGroups">Groups to leave (updates only), by sAMAccountName or objectGUID.</param>
/// <param name="Password">A new user's password from the file, only when the import allows it. Never logged or echoed.</param>
public sealed record AdminImportRow(
    int Line,
    string? Key,
    IReadOnlyDictionary<string, string> Values,
    IReadOnlyList<string>? AddToGroups = null,
    IReadOnlyList<string>? RemoveFromGroups = null,
    string? Password = null)
{
    public override string ToString() =>
        $"{nameof(AdminImportRow)} {{ Line = {Line}, Key = {Key}, Values = [{string.Join(", ", Values?.Keys ?? [])}], AddToGroups = {AddToGroups?.Count ?? 0}, RemoveFromGroups = {RemoveFromGroups?.Count ?? 0}, Password = {(Password is null ? "none" : "given")} }}";
}

/// <summary>Payload of <see cref="AdminImportExportOperations.Preview"/>.</summary>
/// <param name="Match">For updates: how rows name their objects.</param>
/// <param name="Parent">For new users: the container's objectGUID; the template's default OU when null.</param>
/// <param name="Template">For new users: a user template from the <c>AdminTemplates</c> settings.</param>
/// <param name="PasswordsFromFile">For new users: passwords come from the file (needs <see cref="AdminImportExportOptions.AllowPasswordColumn"/>).</param>
/// <param name="ClearEmptyValues">For updates: an empty cell clears the attribute rather than leaving it alone.</param>
public sealed record AdminImportPreviewRequest(
    SessionRequest Session,
    AdminImportMode Mode,
    IReadOnlyList<AdminImportRow> Rows,
    AdminImportMatch Match = AdminImportMatch.SamAccountName,
    string? Parent = null,
    string? Template = null,
    bool PasswordsFromFile = false,
    bool ClearEmptyValues = false)
{
    /// <summary>The most rows a preview may carry, whatever the policy allows.</summary>
    public const int MaxRowsAccepted = 5000;

    /// <summary>As many as one attribute change carries (<see cref="AdminAttributeChangeRequest.MaxChanges"/>), since a row's values are applied in one.</summary>
    public const int MaxColumns = AdminAttributeChangeRequest.MaxChanges;
    public const int MaxValueLength = 2048;
    public const int MaxGroupsPerRow = 20;

    /// <summary>The most characters of values in one preview, so a request stays far below a channel message.</summary>
    public const int MaxTotalLength = 4_000_000;

    public override string ToString() =>
        $"{nameof(AdminImportPreviewRequest)} {{ Mode = {Mode}, Rows = {Rows?.Count ?? 0}, Match = {Match}, Parent = {Parent}, Template = {Template}, PasswordsFromFile = {PasswordsFromFile}, ClearEmptyValues = {ClearEmptyValues} }}";
}

/// <summary>What a row would do.</summary>
public enum AdminImportRowAction
{
    Create,
    Update,
    NoChange,

    /// <summary>A problem stops it: a value that doesn't fit, a name that's taken, an object that can't be found or changed here.</summary>
    Skip,
}

/// <summary>What the preview found for one row.</summary>
/// <param name="Target">The object's name: the one found, or the new user's.</param>
/// <param name="Changes">What would change, one line each (values shown, never a password).</param>
/// <param name="Problem">Why it's skipped.</param>
public sealed record AdminImportPreviewRow(int Line, AdminImportRowAction Action, string? Target, Guid? TargetId, IReadOnlyList<string> Changes, string? Problem = null, string? Code = null);

/// <summary>The preview: every row, and the plan to apply when anything would change.</summary>
/// <param name="PlanId">Null when nothing would change.</param>
public sealed record AdminImportPlan(Guid? PlanId, AdminImportMode Mode, IReadOnlyList<AdminImportPreviewRow> Rows, DateTimeOffset? ExpiresAt);

/// <summary>Payload of <see cref="AdminImportExportOperations.Apply"/>.</summary>
public sealed record AdminImportApplyRequest(SessionRequest Session, Guid PlanId, IReadOnlyList<AdminImportApplyRow> Rows)
{
    public const int MaxRows = 25;

    public override string ToString() => $"{nameof(AdminImportApplyRequest)} {{ PlanId = {PlanId}, Rows = [{string.Join(", ", Rows?.Select(row => row?.Line) ?? [])}] }}";
}

/// <summary>A row to apply. <see cref="Password"/> is the file's password again, for plans that take passwords from the file.</summary>
public sealed record AdminImportApplyRow(int Line, string? Password = null)
{
    public override string ToString() => $"{nameof(AdminImportApplyRow)} {{ Line = {Line}, Password = {(Password is null ? "none" : "given")} }}";
}

public enum AdminImportOutcomeState
{
    Done,

    /// <summary>Some of the row was done (a user created, but a group or a value refused it).</summary>
    PartlyDone,
    NoChange,
    Skipped,
    Failed,
}

/// <summary>What happened to one row.</summary>
/// <param name="NewPassword">A new user's generated password, sent once; never one from the file.</param>
public sealed record AdminImportOutcome(
    int Line,
    AdminImportOutcomeState State,
    string? Target,
    Guid? TargetId,
    string Message,
    string? Code = null,
    string? NewPassword = null)
{
    public override string ToString() =>
        $"{nameof(AdminImportOutcome)} {{ Line = {Line}, State = {State}, Target = {Target}, TargetId = {TargetId}, Message = {Message}, Code = {Code}, NewPassword = {(NewPassword is null ? "none" : "hidden")} }}";
}

/// <param name="NotRun">Rows the plan would have changed that weren't applied.</param>
public sealed record AdminImportSummary(int Done, int NoChange, int Skipped, int Failed, int NotRun);

/// <param name="Summary">Once every row was applied, the plan's summary.</param>
public sealed record AdminImportApplyResult(IReadOnlyList<AdminImportOutcome> Rows, int Remaining, AdminImportSummary? Summary);

/// <summary>Payload of <see cref="AdminImportExportOperations.Finish"/>.</summary>
public sealed record AdminImportFinishRequest(SessionRequest Session, Guid PlanId);
