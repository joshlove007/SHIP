using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;
using Ship.Core.AppTiles;

namespace Ship.Broker.Core.AppTiles;

/// <summary>
/// The <c>AppTiles</c> section of the broker policy (<c>policy.json</c> on the DC): links to the household's or office's
/// other apps, shown on Home as tiles to everyone or to members of chosen groups, and the apps that use the same password
/// (listed after a password change).
/// </summary>
/// <example>
/// <code>
/// "AppTiles": {
///   "AllowPrivateNetwork": true,
///   "Tiles": [
///     { "Name": "Jellyfin", "Url": "https://jellyfin.example.com", "Description": "Movies and TV", "Category": "Media",
///       "Icon": "builtin:movie", "UsesPassword": true },
///     { "Name": "Vaultwarden", "Url": "https://vault.example.com", "Category": "Tools", "Groups": [ "Family" ] },
///     { "Name": "Router", "Url": "http://192.168.1.1", "Category": "Tools", "Groups": [ "Domain Admins" ] }
///   ]
/// }
/// </code>
/// </example>
[SettingsSection("App tiles", Description = "Links to your other apps (Jellyfin, Immich, Vaultwarden...) on everyone's Home page, for everyone or for chosen groups.", Order = 75)]
public sealed class AppTilesPolicy : IValidatableObject
{
    public const string SectionName = "AppTiles";

    public const int MaxTiles = 60;

    /// <summary>Different groups across all tiles: each one is a membership check when someone opens Home.</summary>
    public const int MaxDistinctGroups = 30;

    /// <summary>The tiles, in the order Home shows them (grouped by category). Default: <c>[]</c>.</summary>
    [Display(Name = "Tiles", Description = "Shown on Home in this order, grouped by category.", Order = 1)]
    [MaxLength(MaxTiles)]
    public IReadOnlyList<AppTile> Tiles { get; set; } = [];

    /// <summary>
    /// Allows plain http links to apps on the home network (a private address, or a name such as <c>nas.local</c>), and lets
    /// the portal fetch a site's icon from a private address. Links to the internet always need https. Default: off.
    /// </summary>
    [Display(Name = "Allow plain http on the home network", Description = "For apps at an address like http://192.168.1.20:8096 or http://nas.local. The internet always needs https.", Order = 2)]
    public bool AllowPrivateNetwork { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        for (var i = 0; i < Tiles.Count; i++)
        {
            if (Tiles[i] is { } tile && AppTileUrl.Problem(tile.Url, AllowPrivateNetwork) is { } problem)
            {
                yield return new ValidationResult(problem, [$"{nameof(Tiles)}[{i}].{nameof(AppTile.Url)}"]);
            }
        }

        if (Tiles.Where(tile => tile is not null).SelectMany(tile => tile.Groups).Select(group => group.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).Count() > MaxDistinctGroups)
        {
            yield return new ValidationResult($"Use at most {MaxDistinctGroups} different groups across all tiles.", [nameof(Tiles)]);
        }
    }
}
