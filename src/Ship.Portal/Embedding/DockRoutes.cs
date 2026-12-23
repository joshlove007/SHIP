namespace Ship.Portal.Embedding;

/// <summary>
/// SHIP's own addresses for docking (the protocol's names are in <c>Ship.Core.Dock.DockProtocol</c>): where its pairing page
/// lives (the manifest's <c>pairing.url</c>), and the end of a sign-in or password page opened in a popup from a frame.
/// </summary>
internal static class DockRoutes
{
    /// <summary>The approval page a host opens top-level (§10): GET shows it, a POST to <see cref="PairingAnswerPath"/> answers it.</summary>
    public const string PairingPath = "/connect/dock";

    public const string PairingAnswerPath = PairingPath + "/answer";

    /// <summary>The page a host frames for each surface SHIP offers (Dock 1.1 §8.3): /dock/surface/account-profile and so on.</summary>
    public const string SurfacePrefix = "/dock/surface/";

    public static string SurfacePath(string surface) => SurfacePrefix + surface.Replace('.', '-');

    /// <summary>The surface a page path is, or null.</summary>
    public static string? SurfaceOf(string? path) =>
        Ship.Core.Dock.DockProtocol.SurfaceNames.All.FirstOrDefault(name => string.Equals(SurfacePath(name), path?.TrimEnd('/'), StringComparison.OrdinalIgnoreCase));

    /// <summary>Where a host's browser reads account status (Dock 1.1 §8.4), a public contract path.</summary>
    public const string StatusPath = "/api/dock/v1/status";

    /// <summary>The approval form's fields besides the protocol's own parameters.</summary>
    public const string DecisionField = "decision";

    public const string Allow = "allow";
    public const string Deny = "deny";
    public const string ConsoleField = "console";
    public const string AccountField = "account";

    /// <summary>One checkbox per capability the admin approves (its value is the token).</summary>
    public const string ApproveField = "approve";

    /// <summary>One checkbox per surface the admin approves (its value is the surface name).</summary>
    public const string SurfaceField = "surface";

    /// <summary>The pairing URL's optional list of browser features the host will delegate to the frame (Dock 1.1 §10).</summary>
    public const string PermissionsParameter = "permissions";
    public const string DirectoryField = "directory";

    /// <summary>
    /// What a frame shows instead of a page that takes a password (those are never framed): a button that opens the page,
    /// named in <see cref="LauncherPageParameter"/>, in SHIP's own window.
    /// </summary>
    public const string LauncherPath = "/in-own-window";

    public const string LauncherPageParameter = "page";

    /// <summary>Where a sign-in started in a popup from a frame ends: it tells the frame, then closes.</summary>
    public const string PopupDonePath = "/auth/popup-done";

    /// <summary>Added to the first page a framed page opens in a popup, so the popup knows to tell the frame when it's done.</summary>
    public const string PopupParameter = "ship-popup";
}
