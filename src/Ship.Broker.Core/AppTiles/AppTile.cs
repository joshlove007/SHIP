using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;
using Ship.Core.AppTiles;

namespace Ship.Broker.Core.AppTiles;

/// <summary>One app on Home: its name, where it opens, how it looks, and who sees it.</summary>
public sealed class AppTile : IValidatableObject
{
    public const int MaxGroups = 20;

    /// <summary>What the tile is called, for example <c>Jellyfin</c>.</summary>
    [Display(Name = "Name", Description = "What the tile is called, for example Jellyfin.", Order = 1)]
    [Required]
    [StringLength(40)]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Where the tile opens (in a new tab): an https address, or plain http to an app on the home network when the section
    /// allows it. Never with a user name or password in it.
    /// </summary>
    [Display(Name = "Address", Description = "Where it opens, for example https://jellyfin.example.com. It opens in a new tab.", Order = 2)]
    [Required]
    [StringLength(AppTileUrl.MaxLength)]
    public string Url { get; set; } = string.Empty;

    /// <summary>A short line under the name, for example <c>Movies and TV</c>. Default: none.</summary>
    [Display(Name = "Description", Description = "A short line under the name, for example Movies and TV.", Order = 3)]
    [StringLength(120)]
    public string? Description { get; set; }

    /// <summary>Tiles with the same category are shown together under it, for example <c>Media</c>. Default: none.</summary>
    [Display(Name = "Category", Description = "Tiles with the same category are shown together, for example Media.", Order = 4)]
    [StringLength(40)]
    public string? Category { get; set; }

    /// <summary>
    /// The icon: <c>builtin:</c> and a name, or an image the portal stored (an upload, or the site's own icon fetched once).
    /// Default: none, which shows the name's first letter.
    /// </summary>
    [Display(Name = "Icon", Description = "Pick a built-in icon, upload a small PNG or SVG, or use the site's own icon.", Order = 5)]
    [StringLength(AppTileIcons.MaxLength)]
    [SettingEditor(SettingEditor.AppIcon)]
    public string? Icon { get; set; }

    /// <summary>
    /// Groups (sAMAccountName or distinguished name) whose members see the tile, nested membership included. Empty shows it
    /// to everyone who signs in. A group that can't be found shows it to nobody through that group. Default: <c>[]</c>.
    /// </summary>
    [Display(Name = "Only for members of", Description = "Leave empty to show it to everyone. Nested membership counts.", Order = 6)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(MaxGroups)]
    public IReadOnlyList<string> Groups { get; set; } = [];

    /// <summary>
    /// The app signs in with the same password as SHIP (it uses the directory), so after a password change people are told to
    /// sign in to it again. Default: off.
    /// </summary>
    [Display(Name = "Uses your SHIP password", Description = "After a password change, people are reminded they may need to sign in to it again.", Order = 7)]
    public bool UsesPassword { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        foreach (var (text, field) in new[] { (Name, nameof(Name)), (Description, nameof(Description)), (Category, nameof(Category)) })
        {
            if (text is not null && text.Any(char.IsControl))
            {
                yield return new ValidationResult("Use plain text, on one line.", [field]);
            }
        }

        if (string.IsNullOrWhiteSpace(Name))
        {
            yield return new ValidationResult("Give the tile a name.", [nameof(Name)]);
        }

        // The rule between http and the home network is the section's; here only the shape.
        if (AppTileUrl.Parse(Url) is null)
        {
            yield return new ValidationResult("Enter the app's address, for example https://jellyfin.example.com.", [nameof(Url)]);
        }

        if (Groups.Any(string.IsNullOrWhiteSpace))
        {
            yield return new ValidationResult("Remove the empty group.", [nameof(Groups)]);
        }
    }
}
