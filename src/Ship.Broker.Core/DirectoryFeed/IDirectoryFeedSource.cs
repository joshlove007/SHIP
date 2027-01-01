namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>
/// What the directory feed (suite contract C24, docs/directory-feed.md) reads from a directory: every person account and
/// every group with its direct members, as the broker. Everything the feed decides (who is in scope, which groups show, nested
/// helper groups, what changed) is worked out from these two lists in <see cref="DirectoryFeed"/>, so another kind of broker
/// (Samba AD, OpenLDAP) only has to implement this.
/// </summary>
public interface IDirectoryFeedSource
{
    /// <summary>
    /// Every person account (never computers), up to <see cref="DirectoryFeedLimits.MaxUsers"/>. Throws
    /// <see cref="DirectoryFeedUnreadableException"/> when the list couldn't be read completely: a list cut short must never look whole.
    /// </summary>
    Task<IReadOnlyList<FeedSourceUser>> ReadUsersAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Every group with its direct members (people and groups), up to <see cref="DirectoryFeedLimits.MaxGroups"/> groups and
    /// <see cref="DirectoryFeedLimits.MaxMembersPerGroup"/> members each. Throws <see cref="DirectoryFeedUnreadableException"/> when
    /// anything was cut short or couldn't be read.
    /// </summary>
    Task<IReadOnlyList<FeedSourceGroup>> ReadGroupsAsync(CancellationToken cancellationToken);
}

/// <summary>A person account as the directory has it.</summary>
/// <param name="Id">The account's objectGUID (the feed's key).</param>
/// <param name="Locked">Locked out now (a lockout that has timed out is not locked).</param>
/// <param name="Sid">The account's objectSid: the built-in Administrator and Guest are left out by it.</param>
/// <param name="AppAccount">One of the bind accounts "Connect an app" makes, which the feed leaves out.</param>
/// <param name="PrimaryGroupSid">The objectSid of the account's primary group (primaryGroupID), which AD leaves out of <c>member</c>.</param>
/// <param name="CriticalSystemObject">isCriticalSystemObject is TRUE (built-in accounts such as krbtgt and DefaultAccount).</param>
/// <param name="ServicePrincipal">The account has a servicePrincipalName (only whether it has one is read).</param>
/// <param name="UserPrincipalName">Its UPN, only to recognise SHIP's own SMTP login; never sent.</param>
/// <param name="Description">Its description, only to recognise Entra Connect's account; never sent.</param>
public sealed record FeedSourceUser(Guid Id, string SamAccountName, string? DisplayName, string? Mail, bool Enabled, bool Locked, string PrimaryGroupSid, string Sid, bool AppAccount = false,
    bool CriticalSystemObject = false, bool ServicePrincipal = false, string? Description = null, string? UserPrincipalName = null);

/// <summary>
/// A group with the members its <c>member</c> attribute lists, by objectGUID (people and groups alike; anything else is left
/// out). The people who have it as their primary group are added by <see cref="DirectoryFeed"/>, through <paramref name="Sid"/>.
/// </summary>
public sealed record FeedSourceGroup(Guid Id, string Name, string DistinguishedName, IReadOnlyList<Guid> MemberIds, string Sid);

/// <summary>The directory couldn't be read completely, so the feed answers "unavailable" rather than a list that looks whole.</summary>
public sealed class DirectoryFeedUnreadableException : Exception
{
    public DirectoryFeedUnreadableException()
    {
    }

    public DirectoryFeedUnreadableException(string message)
        : base(message)
    {
    }

    public DirectoryFeedUnreadableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>A group the app's settings name is missing, renamed or shared by two groups, so there is no answer until that's put right.</summary>
public sealed class DirectoryFeedGroupUnresolvedException : Exception
{
    public DirectoryFeedGroupUnresolvedException()
    {
    }

    public DirectoryFeedGroupUnresolvedException(string group)
        : base($"The group '{group}' doesn't resolve to exactly one group.") => Group = group;

    public DirectoryFeedGroupUnresolvedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>The name as the app's settings have it.</summary>
    public string Group { get; } = string.Empty;
}

/// <summary>What the feed reads at most, so one call can't make the broker read without end.</summary>
public static class DirectoryFeedLimits
{
    public const int MaxUsers = 20_000;
    public const int MaxGroups = 5_000;
    public const int MaxMembersPerGroup = 5_000;
}

/// <summary>The source of a directory that has none: it can't read, so the feed has no answer.</summary>
internal sealed class NoDirectoryFeedSource : IDirectoryFeedSource
{
    public Task<IReadOnlyList<FeedSourceUser>> ReadUsersAsync(CancellationToken cancellationToken) =>
        throw new DirectoryFeedUnreadableException("This directory has no feed.");

    public Task<IReadOnlyList<FeedSourceGroup>> ReadGroupsAsync(CancellationToken cancellationToken) =>
        throw new DirectoryFeedUnreadableException("This directory has no feed.");
}
