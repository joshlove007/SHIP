namespace Ship.Channel;

/// <summary>
/// App tiles on Home: links to the family's or the office's other apps (Jellyfin, Immich, Vaultwarden...), which an admin
/// lists in Settings (the broker policy's <c>AppTiles</c> section) and shows to everyone or to members of chosen groups.
/// The broker decides which tiles a signed-in user sees, from their group membership.
/// </summary>
public static class AppTileOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="AppTileList"/>: the tiles the signed-in user may see, in the admin's order.</summary>
    public const string Mine = "apptiles.mine";

    /// <summary>
    /// <see cref="AdminUserRequest"/> → <see cref="AppTileList"/>: the tiles another person would see, for their page in the
    /// admin console. Needs the console's gate, and only for a user the admin can read.
    /// </summary>
    public const string OfUser = "apptiles.ofUser";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to app tiles.</summary>
public static class AppTileErrorCodes
{
    /// <summary>The broker's <c>AppTiles</c> settings can't be used right now, so no tiles are shown.</summary>
    public const string Unavailable = "apptiles_unavailable";
}

/// <summary>One tile as the portal shows it.</summary>
/// <param name="Url">The link, already checked and in canonical form (https, or http on a home network when allowed).</param>
/// <param name="Icon">
/// How the icon is written in policy.json: null (the first letter), <c>builtin:name</c>, or the name of an image the portal
/// stored (see <c>Ship.Core.AppTiles.AppTileIcons</c>).
/// </param>
/// <param name="UsesPassword">Whether the app signs in with the same password as SHIP, so it asks again after a change.</param>
public sealed record AppTileView(string Name, string Url, string? Description, string? Category, string? Icon, bool UsesPassword);

/// <summary>The tiles a signed-in user may see.</summary>
public sealed record AppTileList(IReadOnlyList<AppTileView> Tiles);
