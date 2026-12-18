using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>The directory side of the Settings area's pickers. Everything runs as the admin (S4U).</summary>
public interface ISettingsDirectory
{
    /// <summary>
    /// Runs <paramref name="search"/> as <paramref name="admin"/>: OUs and containers under the domain, groups, or attributes
    /// in the schema. Returns at most <see cref="SettingsDirectorySearch.MaxResults"/> + 1 entries, so the caller can tell
    /// there are more.
    /// </summary>
    Task<IReadOnlyList<SettingsDirectoryEntry>> SearchAsync(DirectoryAccount admin, SettingsDirectorySearch search, CancellationToken cancellationToken);
}

/// <summary>A picker search as the directory runs it. <see cref="LdapFilter"/> is built (and escaped) by the broker, never by the portal.</summary>
public sealed record SettingsDirectorySearch(SettingsDirectoryKind Kind, string Text, string LdapFilter, int MaxResults);
