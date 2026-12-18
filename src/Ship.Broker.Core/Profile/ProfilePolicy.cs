using Ship.Channel;

namespace Ship.Broker.Core.Profile;

/// <summary>
/// The <c>Profile</c> section of the broker policy (<c>policy.json</c> on the DC): what signed-in users may change on their
/// own entry.
/// </summary>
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
    /// other names are ignored. An empty list turns field editing off. Default: <c>otherMailbox</c> and <c>mobile</c>.
    /// </summary>
    public IReadOnlyList<string> EditableAttributes { get; set; } = [ProfileAttributes.RecoveryEmail, ProfileAttributes.Mobile];

    /// <summary>Lets users set and remove their own photo (jpegPhoto and thumbnailPhoto). Default: on.</summary>
    public bool PhotoEnabled { get; set; } = true;

    /// <summary>
    /// The only attributes the broker writes with its own rights when the user's own rights aren't enough. An empty list
    /// means every change is made with the user's rights only. Default: <c>otherMailbox</c>, <c>mobile</c>,
    /// <c>jpegPhoto</c> and <c>thumbnailPhoto</c>.
    /// </summary>
    public IReadOnlyList<string> BrokerWritableAttributes { get; set; } =
        [ProfileAttributes.RecoveryEmail, ProfileAttributes.Mobile, ProfileAttributes.Photo, ProfileAttributes.Thumbnail];

    public IReadOnlySet<string> Editable => ToSet(EditableAttributes);

    public IReadOnlySet<string> BrokerWritable => ToSet(BrokerWritableAttributes);

    private static HashSet<string> ToSet(IEnumerable<string> names) =>
        new(names.Where(name => !string.IsNullOrWhiteSpace(name)).Select(name => name.Trim()), StringComparer.OrdinalIgnoreCase);
}
