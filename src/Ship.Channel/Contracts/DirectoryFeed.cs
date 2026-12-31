namespace Ship.Channel;

/// <summary>Error codes of the directory feed (docs/directory-feed.md).</summary>
public static class DirectoryFeedErrorCodes
{
    /// <summary>The cursor (or page token) is too old, isn't one SHIP made, or belongs to an earlier arrangement: start with a snapshot.</summary>
    public const string ResyncRequired = "directory_feed_resync_required";

    /// <summary>The directory couldn't be read completely, so there is no answer.</summary>
    public const string Unreadable = "directory_feed_unreadable";
}

/// <summary>What <see cref="DirectoryFeedItem.Type"/> can be.</summary>
public static class DirectoryFeedTypes
{
    public const string User = "user";
    public const string Group = "group";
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
    DateTimeOffset? ChangedAt = null);

/// <summary>One page of the feed, from a snapshot or from changes.</summary>
/// <param name="Next">A snapshot's token for its next page; null on the last one (and always for changes).</param>
/// <param name="Cursor">Where changes go on from, opaque to the app.</param>
/// <param name="More">Changes: there are more to read now.</param>
public sealed record DirectoryFeedPage(IReadOnlyList<DirectoryFeedItem> Items, string? Next, string Cursor, bool More);
