using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Channel;
using Ship.Core.AppTiles;

namespace Ship.Broker.Core.AppTiles;

/// <summary>
/// Which tiles an account sees: a tile without groups is for everyone, one with groups only for their members (nested
/// groups count), checked the same way as the admin and helpdesk groups. A group that can't be found, or a check that
/// fails, counts as one the account isn't in, so a tile is never shown by mistake. Each group is checked once per request.
/// </summary>
public sealed partial class AppTileVisibility(IAdminDirectory directory, ILogger<AppTileVisibility> logger)
{
    /// <summary>The tiles from <paramref name="tiles"/> <paramref name="account"/> may see, in the same order, as the portal shows them.</summary>
    public async Task<IReadOnlyList<AppTileView>> VisibleAsync(
        DirectoryAccount account, AppTilesPolicy policy, IEnumerable<AppTile> tiles, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(tiles);
        var memberships = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var visible = new List<AppTileView>();
        foreach (var tile in tiles.Take(AppTilesPolicy.MaxTiles))
        {
            // A link the section's rules don't allow (a hand edit the broker started with) is left out, never passed on.
            if (tile is null || AppTileUrl.ForBrowser(tile.Url, policy.AllowPrivateNetwork) is not { } url || string.IsNullOrWhiteSpace(tile.Name) ||
                !await MaySeeAsync(account, tile, memberships, cancellationToken))
            {
                continue;
            }

            visible.Add(new AppTileView(
                tile.Name.Trim(), url, Blank(tile.Description), Blank(tile.Category), AppTileIcons.IsValid(tile.Icon) ? Blank(tile.Icon) : null, tile.UsesPassword));
        }

        return visible;
    }

    private async Task<bool> MaySeeAsync(DirectoryAccount account, AppTile tile, Dictionary<string, bool> memberships, CancellationToken cancellationToken)
    {
        if (tile.Groups.Count == 0)
        {
            return true;
        }

        // Only groups listed count; a list of nothing but blanks shows the tile to nobody rather than to everyone.
        foreach (var group in tile.Groups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()).Take(AppTile.MaxGroups))
        {
            if (!memberships.TryGetValue(group, out var member))
            {
                // A directory that ignores cancellation still never gets asked about the next group.
                cancellationToken.ThrowIfCancellationRequested();
                // Bounded work per request, whatever the policy says (Settings refuses more).
                member = memberships.Count < AppTilesPolicy.MaxDistinctGroups && await IsMemberAsync(account, group, cancellationToken);
                memberships[group] = member;
            }

            if (member)
            {
                return true;
            }
        }

        return false;
    }

    private async Task<bool> IsMemberAsync(DirectoryAccount account, string group, CancellationToken cancellationToken)
    {
        try
        {
            return await directory.IsMemberOfGroupAsync(account, group, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogMembershipUnknown(logger, ex, group, account.SamAccountName);
            return false;
        }
    }

    private static string? Blank(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();

    [LoggerMessage(EventId = 8201, Level = LogLevel.Warning,
        Message = "App tiles for {Account}: membership of '{Group}' couldn't be checked, so its tiles are hidden from them.")]
    private static partial void LogMembershipUnknown(ILogger logger, Exception exception, string group, string account);
}
