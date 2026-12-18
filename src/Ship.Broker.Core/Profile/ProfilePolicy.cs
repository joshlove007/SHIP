using Microsoft.Extensions.Configuration;
using Ship.Channel;

namespace Ship.Broker.Core.Profile;

/// <summary>The "Profile" section of the broker's policy.json: what signed-in users may change on their own entry.</summary>
/// <example>
/// <code>
/// "Profile": {
///   "EditableAttributes": [ "otherMailbox", "mobile" ],
///   "PhotoEnabled": true,
///   "BrokerWritableAttributes": [ "otherMailbox", "mobile", "jpegPhoto", "thumbnailPhoto" ]
/// }
/// </code>
/// </example>
public sealed class ProfilePolicy
{
    public const string SectionName = "Profile";

    /// <summary>
    /// Attributes users may edit. Only attributes SHIP knows how to validate (see <c>ProfileFields</c>) can be edited;
    /// other names are ignored. An empty list turns field editing off.
    /// </summary>
    public IReadOnlyList<string> EditableAttributes { get; set; } = [ProfileAttributes.RecoveryEmail, ProfileAttributes.Mobile];

    /// <summary>Whether users may set and remove their own photo (jpegPhoto and thumbnailPhoto).</summary>
    public bool PhotoEnabled { get; set; } = true;

    /// <summary>
    /// The only attributes the broker writes with its own rights when the user's own rights aren't enough. An empty list
    /// means every change is made with the user's rights only.
    /// </summary>
    public IReadOnlyList<string> BrokerWritableAttributes { get; set; } =
        [ProfileAttributes.RecoveryEmail, ProfileAttributes.Mobile, ProfileAttributes.Photo, ProfileAttributes.Thumbnail];

    public IReadOnlySet<string> Editable => ToSet(EditableAttributes);

    public IReadOnlySet<string> BrokerWritable => ToSet(BrokerWritableAttributes);

    /// <summary>
    /// Reads the section by hand rather than with the configuration binder: the binder appends configured list items
    /// to the defaults instead of replacing them, and can't tell an empty list from a missing one.
    /// </summary>
    public void Load(IConfiguration section)
    {
        ArgumentNullException.ThrowIfNull(section);
        foreach (var setting in section.GetChildren())
        {
            switch (setting.Key.ToUpperInvariant())
            {
                case "EDITABLEATTRIBUTES":
                    EditableAttributes = ReadList(setting);
                    break;
                case "BROKERWRITABLEATTRIBUTES":
                    BrokerWritableAttributes = ReadList(setting);
                    break;
                case "PHOTOENABLED":
                    PhotoEnabled = bool.TryParse(setting.Value, out var enabled)
                        ? enabled
                        : throw new InvalidOperationException($"{setting.Path} in policy.json must be true or false.");
                    break;
            }
        }
    }

    // A JSON array (an empty one is present with a null value), or a comma-separated string.
    private static string[] ReadList(IConfigurationSection setting) =>
        setting.Value is { } text
            ? text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : [.. setting.GetChildren().Select(item => item.Value).OfType<string>()];

    private static HashSet<string> ToSet(IEnumerable<string> names) =>
        new(names.Where(name => !string.IsNullOrWhiteSpace(name)).Select(name => name.Trim()), StringComparer.OrdinalIgnoreCase);
}
