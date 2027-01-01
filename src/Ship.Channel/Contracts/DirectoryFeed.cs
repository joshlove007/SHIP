namespace Ship.Channel;

/// <summary>The directory feed's broker operations (docs/directory-feed.md). Both answer <see cref="DirectoryFeedPage"/>.</summary>
public static class DirectoryFeedOperations
{
    /// <summary><see cref="DirectoryFeedRequest"/> with <c>Page</c>: a page of everything the app sees now.</summary>
    public const string Snapshot = "directory.feed.snapshot";

    /// <summary><see cref="DirectoryFeedRequest"/> with <c>Cursor</c>: what changed since it.</summary>
    public const string Changes = "directory.feed.changes";
}

/// <summary>
/// Payload of both directory feed operations. The broker reads nothing about the app but its id and its proof (from the client
/// credentials grant): which people and groups it sees comes from the broker's own registration of the app.
/// </summary>
/// <param name="Proof">The broker's proof from the grant, for this app.</param>
/// <param name="Page">Snapshot: the previous page's <c>Next</c>, or null for the first.</param>
/// <param name="Cursor">Changes: where to go on from.</param>
public sealed record DirectoryFeedRequest(string ClientId, string Proof, string? Page, string? Cursor, int Limit)
{
    public override string ToString() => $"{nameof(DirectoryFeedRequest)} {{ ClientId = {ClientId} }}";
}

/// <summary>Error codes of the directory feed (docs/directory-feed.md).</summary>
public static class DirectoryFeedErrorCodes
{
    /// <summary>The proof isn't a live one for this app, or the app's directory feed was turned off.</summary>
    public const string NotAllowed = "directory_feed_not_allowed";

    /// <summary>The cursor (or page token) is too old, isn't one SHIP made, or belongs to an earlier arrangement: start with a snapshot.</summary>
    public const string ResyncRequired = "directory_feed_resync_required";

    /// <summary>A <see cref="ResyncRequired"/> whose cause is known: who may sign in to the app, or its group filter, changed.</summary>
    public const string FilterChanged = "directory_feed_filter_changed";

    /// <summary>A group the app's settings name doesn't resolve to exactly one group, so there is no answer.</summary>
    public const string GroupUnresolved = "directory_feed_group_unresolved";

    /// <summary>The directory couldn't be read completely, so there is no answer.</summary>
    public const string Unreadable = "directory_feed_unreadable";
}

/// <summary>What <see cref="DirectoryFeedItem.Type"/> can be.</summary>
public static class DirectoryFeedTypes
{
    public const string User = "user";
    public const string Group = "group";
}

/// <summary>
/// What <see cref="DirectoryFeedItem.Kind"/> can be (C24 revision 1.1). A user sent without one is a person; it's a display
/// hint for apps, never a reason to give or take access.
/// </summary>
public static class DirectoryFeedKinds
{
    public const string Person = "person";
    public const string Service = "service";
    public const string System = "system";
}

/// <summary>Why something is sent as a removal.</summary>
public static class DirectoryFeedReasons
{
    public const string Deleted = "deleted";
    public const string OutOfScope = "out-of-scope";
}

/// <summary>
/// One entry of the directory feed: a person, a group or a removal. Keyed by <see cref="Id"/> (an objectGUID); names are
/// display text only. A removal has just <see cref="Type"/>, <see cref="Id"/>, <see cref="Deleted"/> and <see cref="Reason"/>.
/// </summary>
/// <param name="Username">A person's sAMAccountName.</param>
/// <param name="Name">A group's name; null for a hidden helper group, which never gets one.</param>
/// <param name="Members">A group's direct members that are people in the feed.</param>
/// <param name="MemberGroups">A group's direct nested groups.</param>
/// <param name="Hidden">A nested group the app's group filter doesn't list, sent for structure only.</param>
/// <param name="ChangedAt">When SHIP saw the entry change.</param>
/// <param name="Kind">A user's <see cref="DirectoryFeedKinds"/> when it isn't a person; left out for a person (C24 1.1).</param>
public sealed record DirectoryFeedItem(
    string Type,
    Guid Id,
    bool Deleted = false,
    string? Reason = null,
    string? Username = null,
    string? DisplayName = null,
    string? Email = null,
    bool? Enabled = null,
    bool? Locked = null,
    DateTimeOffset? LockedUntil = null,
    string? Name = null,
    IReadOnlyList<Guid>? Members = null,
    IReadOnlyList<Guid>? MemberGroups = null,
    bool? Hidden = null,
    DateTimeOffset? ChangedAt = null,
    string? Kind = null);

/// <summary>One page of the feed, from a snapshot or from changes.</summary>
/// <param name="Next">A snapshot's token for its next page; null on the last one (and always for changes).</param>
/// <param name="Cursor">Where changes go on from, opaque to the app.</param>
/// <param name="More">Changes: there are more to read now.</param>
public sealed record DirectoryFeedPage(IReadOnlyList<DirectoryFeedItem> Items, string? Next, string Cursor, bool More, DirectoryFeedTotals? Totals = null);

/// <summary>How many people and groups (hidden ones too) the app sees; with a snapshot's pages only.</summary>
public sealed record DirectoryFeedTotals(int People, int Groups);
