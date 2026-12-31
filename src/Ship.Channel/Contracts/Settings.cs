using System.Text.Json;

namespace Ship.Channel;

/// <summary>
/// The Settings area: the broker policy (who may do what) as screens the portal can build without knowing any feature.
/// Every operation takes the admin's <see cref="SessionRequest"/>; the broker checks the session belongs to a member of the
/// admin group, exactly like the directory admin console, and changes also need a recent sign-in.
/// </summary>
public static class SettingsOperations
{
    /// <summary><see cref="SettingsGetRequest"/> → <see cref="SettingsOverview"/>.</summary>
    public const string Get = "settings.get";

    /// <summary><see cref="SettingsUpdateRequest"/> → <see cref="SettingsUpdateResult"/>. Needs a recent sign-in.</summary>
    public const string Update = "settings.update";

    /// <summary>
    /// <see cref="SettingsResetRequest"/> → <see cref="SettingsUpdateResult"/>: removes a section from policy.json so every
    /// setting in it is back at its default. Needs a recent sign-in. The way out for a section that can't be read.
    /// </summary>
    public const string Reset = "settings.reset";

    /// <summary><see cref="SettingsActionRequest"/> → <see cref="SettingsActionResult"/>, for example sending a test email.</summary>
    public const string RunAction = "settings.action";

    /// <summary><see cref="SettingsDirectorySearchRequest"/> → <see cref="SettingsDirectorySearchResult"/>, run as the admin.</summary>
    public const string SearchDirectory = "settings.directory.search";
}

/// <summary>
/// <see cref="BrokerResponse.ErrorCode"/> values specific to Settings. Admin checks use <see cref="AdminErrorCodes"/>
/// (not an admin, no admin group, sign in again) and generic ones come from <see cref="BrokerErrorCodes"/>.
/// </summary>
public static class SettingsErrorCodes
{
    /// <summary>The broker has no settings section with that name (for example an older broker).</summary>
    public const string UnknownSection = "settings_unknown_section";

    /// <summary>Someone else saved this section (or edited policy.json) after it was read. Read it again and redo the change.</summary>
    public const string Conflict = "settings_conflict";

    /// <summary>The section has no action with that name.</summary>
    public const string UnknownAction = "settings_unknown_action";

    /// <summary>
    /// The section's settings in policy.json can't be read, so it can't be saved here (saving would replace what's written
    /// there with values the admin never saw). Fix policy.json by hand, or reset the section.
    /// </summary>
    public const string Unreadable = "settings_unreadable";

    /// <summary>
    /// policy.json on the DC has a change the broker couldn't read (it runs on the last good copy). Nothing is saved until the
    /// file is fixed or the change undone by hand, so Settings never writes over that edit.
    /// </summary>
    public const string FilePending = "settings_file_pending";
}

/// <summary>What a setting holds, which decides how the portal edits it.</summary>
public enum SettingKind
{
    /// <summary>On or off (JSON true or false).</summary>
    Toggle,

    /// <summary>A whole number.</summary>
    WholeNumber,

    /// <summary>A number that may have decimals.</summary>
    Number,

    /// <summary>Text.</summary>
    Text,

    /// <summary>A length of time, as <c>d.hh:mm:ss</c> text (for example <c>00:15:00</c>).</summary>
    Duration,

    /// <summary>One of <see cref="SettingField.Choices"/>, by value.</summary>
    Choice,

    /// <summary>A list of text values (a JSON array of strings).</summary>
    TextList,

    /// <summary>A group of settings, described by <see cref="SettingField.Fields"/> (a JSON object).</summary>
    Group,

    /// <summary>A list of groups of settings, each described by <see cref="SettingField.Fields"/> (a JSON array of objects).</summary>
    GroupList,

    /// <summary>Write-only: the value never leaves the broker, only <see cref="SettingField.IsSet"/>.</summary>
    Secret,
}

/// <summary>A more specific editor for a setting, when its kind alone doesn't say enough.</summary>
public enum SettingEditorKind
{
    Default,

    /// <summary>An LDAP distinguished name, such as an OU. The portal offers a directory picker.</summary>
    DistinguishedName,

    /// <summary>An AD group, by sAMAccountName or distinguished name. The portal offers a group picker.</summary>
    Group,

    /// <summary>An attribute's lDAPDisplayName. The portal offers the schema's attributes.</summary>
    LdapAttribute,

    /// <summary>Longer text over several lines.</summary>
    MultilineText,

    /// <summary>Write-only, see <see cref="SettingKind.Secret"/>.</summary>
    Secret,

    /// <summary>An app tile's icon (see <c>Ship.Core.AppTiles.AppTileIcons</c>). The portal offers built-in icons, an upload and the site's own icon.</summary>
    AppIcon,

    /// <summary>
    /// Shown, never edited in the form: an action sets it (for example an app's client secret hash). The portal sends back the
    /// value it was given; the feature's own checks refuse any other.
    /// </summary>
    ReadOnly,

    /// <summary>Text compared exactly, case included (for example redirect URIs): a list may hold two that differ only in case.</summary>
    ExactText,

    /// <summary>A tab's path on a docked portal: a hash link to it (<c>/#SHIP</c>) is turned into the path.</summary>
    PortalTab,
}

/// <summary>Payload of <see cref="SettingsOperations.Get"/>.</summary>
/// <param name="Section">Only this section's details (the list of sections always comes back); null for all of them.</param>
/// <param name="Export">The answer goes into a file the admin downloads; the broker records that.</param>
public sealed record SettingsGetRequest(SessionRequest Session, string? Section = null, bool Export = false);

/// <summary>The broker's settings as an admin sees them.</summary>
/// <param name="Sections">Every section, in menu order.</param>
/// <param name="Details">The full description and values of the requested section, or of all of them.</param>
/// <param name="Problem">
/// Set when policy.json on the DC couldn't be used as it is (for example a hand edit with a mistake), so the broker kept the
/// last good settings: the reader's message, naming the setting or line. Nothing can be saved until the file is fixed or
/// the change undone by hand (<see cref="SettingsErrorCodes.FilePending"/>).
/// </param>
/// <param name="RecentSignInUntil">Until when this session may save changes without signing in again.</param>
public sealed record SettingsOverview(
    IReadOnlyList<SettingsSectionSummary> Sections,
    IReadOnlyList<SettingsSection> Details,
    string? Problem,
    DateTimeOffset? RecentSignInUntil);

/// <summary>A section in the Settings menu.</summary>
/// <param name="Key">The section's name in policy.json, for example <c>Recovery</c>.</param>
public sealed record SettingsSectionSummary(string Key, string Title, string? Description, int Order);

/// <summary>
/// Something to check about one item of a list setting: the item of the list <paramref name="Setting"/> whose
/// <paramref name="Field"/> is <paramref name="Value"/>.
/// </summary>
public sealed record SettingRowWarning(string Setting, string Field, string Value, string Message);

/// <summary>One page of settings with its current values.</summary>
/// <param name="Version">Identifies the values as read; send it back with a change so the broker can refuse when they changed meanwhile.</param>
/// <param name="Problem">
/// Why the section's settings in policy.json can't be read, when they can't. Then <see cref="SettingField.Value"/> is never
/// set, the section can't be saved (<see cref="SettingsErrorCodes.Unreadable"/>), and it can only be fixed by hand or reset
/// to its defaults (<see cref="SettingsOperations.Reset"/>).
/// </param>
/// <param name="Warning">Something the admin should check, shown at the top of the section (for example a lost key).</param>
/// <param name="Written">
/// The settings written in policy.json for this section (even at their defaults), or null when policy.json has no such
/// section. The setup wizard counts a section (or a setting) as set up when it's written.
/// </param>
public sealed record SettingsSection(
    string Key,
    string Title,
    string? Description,
    int Order,
    string Version,
    IReadOnlyList<SettingField> Fields,
    IReadOnlyList<SettingsActionInfo> Actions,
    string? Problem = null,
    string? Warning = null,
    IReadOnlyList<string>? Written = null,
    IReadOnlyList<SettingRowWarning>? RowWarnings = null)
{
    /// <summary>False when the section's settings can't be read (see <see cref="Problem"/>).</summary>
    public bool CanSave => Problem is null;

    /// <summary>Whether policy.json has this section, even as <c>{}</c>.</summary>
    public bool IsWritten => Written is not null;

    /// <summary>Whether policy.json has this setting in this section, even at its default.</summary>
    public bool IsSettingWritten(string key) => Written?.Contains(key, StringComparer.OrdinalIgnoreCase) == true;
}

/// <summary>One setting: how to show and check it, its default and its current value.</summary>
public sealed record SettingField
{
    /// <summary>The property name, as in policy.json (for example <c>MaxPerHour</c>).</summary>
    public required string Key { get; init; }

    public required string Label { get; init; }

    public string? Description { get; init; }

    /// <summary>Settings with the same group are shown together, under this heading.</summary>
    public string? Group { get; init; }

    public int Order { get; init; }

    public required SettingKind Kind { get; init; }

    public SettingEditorKind Editor { get; init; }

    /// <summary>Whether the setting may be left empty (no value).</summary>
    public bool Optional { get; init; }

    public SettingRules? Rules { get; init; }

    /// <summary>The values a <see cref="SettingKind.Choice"/> may take.</summary>
    public IReadOnlyList<SettingChoice>? Choices { get; init; }

    /// <summary>The settings inside an <see cref="SettingKind.Group"/>, or inside each item of an <see cref="SettingKind.GroupList"/>.</summary>
    public IReadOnlyList<SettingField>? Fields { get; init; }

    /// <summary>The default, as JSON in the same shape as <see cref="Value"/>.</summary>
    public JsonElement? Default { get; init; }

    /// <summary>The default in words, for "Default: ..." (null when there's nothing useful to say).</summary>
    public string? DefaultText { get; init; }

    /// <summary>The current value as JSON. Never set for secrets.</summary>
    public JsonElement? Value { get; init; }

    /// <summary>For secrets: whether a value is stored.</summary>
    public bool? IsSet { get; init; }

    /// <summary>For secrets: false when this broker has nowhere to keep it, so it can't be changed here.</summary>
    public bool? CanStore { get; init; }
}

/// <summary>Checks the portal can make while editing. The broker checks again when saving.</summary>
/// <param name="MinLength">Characters for text, items for lists.</param>
/// <param name="MaxLength">Characters for text, items for lists.</param>
public sealed record SettingRules(
    bool Required = false,
    double? Minimum = null,
    double? Maximum = null,
    int? MinLength = null,
    int? MaxLength = null,
    string? Pattern = null,
    string? PatternMessage = null);

public sealed record SettingChoice(string Value, string Label, string? Description = null);

/// <summary>Something an admin can do from a section besides saving, such as sending a test email.</summary>
/// <param name="InputLabel">When set, the portal asks for one value with this label before running the action.</param>
/// <param name="InputType">The kind of value asked for: <c>email</c> or <c>text</c>.</param>
public sealed record SettingsActionInfo(string Key, string Label, string? Description = null, string? InputLabel = null, string? InputType = null);

/// <summary>Payload of <see cref="SettingsOperations.Update"/>: one section's new values.</summary>
/// <param name="Version">The <see cref="SettingsSection.Version"/> the change was made on.</param>
/// <param name="Values">A JSON object of setting keys and their new values. Settings left out keep their current value.</param>
/// <param name="Secrets">Write-only settings to store or clear. Left out ones stay as they are.</param>
/// <param name="KeepWritten">
/// Settings to write into policy.json even when they're at their default (an explicit choice, such as the setup wizard's
/// "admins from anywhere"). Given at all, even empty, it keeps the section in policy.json (as <c>{}</c> at least), so it
/// counts as set up. Settings already written stay written either way.
/// </param>
public sealed record SettingsUpdateRequest(
    SessionRequest Session, string Section, string Version, JsonElement Values, IReadOnlyList<SettingSecretChange>? Secrets = null,
    IReadOnlyList<string>? KeepWritten = null)
{
    public const int MaxKeepWritten = 50;

    /// <summary>
    /// The values come from a settings file or a backup: the "Confirm it's you" choices keep whichever is stronger, the current one
    /// or the imported one. An import must set this.
    /// </summary>
    public bool Imported { get; init; }

    public override string ToString() =>
        $"{nameof(SettingsUpdateRequest)} {{ Section = {Section}, Version = {Version}, Secrets = {Secrets?.Count ?? 0} }}";
}

/// <summary>Payload of <see cref="SettingsOperations.Reset"/>.</summary>
/// <param name="Version">The <see cref="SettingsSection.Version"/> the admin saw, so a reset of something changed meanwhile is refused.</param>
public sealed record SettingsResetRequest(SessionRequest Session, string Section, string Version);

/// <summary>A new value for a write-only setting, or null to clear it.</summary>
public sealed record SettingSecretChange(string Field, string? Value)
{
    public override string ToString() => $"{nameof(SettingSecretChange)} {{ Field = {Field}, Clear = {Value is null} }}";
}

/// <summary>What happened to a change: the section as saved, or what needs fixing (nothing was saved then).</summary>
public sealed record SettingsUpdateResult(SettingsSection? Section, IReadOnlyList<SettingFieldError> Errors)
{
    public bool Saved => Section is not null && Errors.Count == 0;

    /// <summary>For an import: stronger "Confirm it's you" choices already here were kept instead of the file's.</summary>
    public bool KeptStronger { get; init; }
}

/// <summary>A problem with one setting.</summary>
/// <param name="Field">Its path, such as <c>MaxPerHour</c> or <c>Profiles[0].Name</c>; empty for the section as a whole.</param>
public sealed record SettingFieldError(string Field, string Message);

/// <summary>Payload of <see cref="SettingsOperations.RunAction"/>.</summary>
public sealed record SettingsActionRequest(SessionRequest Session, string Section, string Action, string? Input = null)
{
    public const int MaxInputLength = 320;
}

/// <summary>How an action went, in words for the admin (for a failed test email, the mail server's error).</summary>
/// <param name="Details">More lines to show under the message as a list, for example who a preview found.</param>
public sealed record SettingsActionResult(bool Succeeded, string Message, IReadOnlyList<string>? Details = null);

/// <summary>What a directory picker looks for.</summary>
public enum SettingsDirectoryKind
{
    /// <summary>OUs and containers (values are distinguished names).</summary>
    Container,

    /// <summary>Groups (values are sAMAccountNames).</summary>
    Group,

    /// <summary>Attributes in the schema (values are lDAPDisplayNames).</summary>
    Attribute,
}

/// <summary>Payload of <see cref="SettingsOperations.SearchDirectory"/>.</summary>
public sealed record SettingsDirectorySearchRequest(SessionRequest Session, SettingsDirectoryKind Kind, string? Query)
{
    public const int MaxQueryLength = 64;
}

/// <param name="Value">What goes into the setting.</param>
/// <param name="Detail">A second line, such as where an OU is.</param>
public sealed record SettingsDirectoryEntry(string Value, string Label, string? Detail = null);

public sealed record SettingsDirectorySearchResult(IReadOnlyList<SettingsDirectoryEntry> Entries, bool HasMore);
