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

    /// <summary>The surface a local return URL names, including a card fragment; never an off-site address.</summary>
    public static string? SurfaceOfReturnUrl(string? target) =>
        target is { Length: > 0 and <= 2048 } && target[0] == '/' && !target.StartsWith("//", StringComparison.Ordinal) &&
        !target.Contains('\\', StringComparison.Ordinal) && !target.Any(c => char.IsControl(c) || c == ' ')
            ? SurfaceOf(target.Split('?', '#')[0])
            : null;

    /// <summary>A safe surface return or the fixed popup completion address; ordinary sign-in targets are not carried by an unprotected form field.</summary>
    public static string? SafeSurfaceReturn(string? target) =>
        string.Equals(target, PopupDonePath, StringComparison.Ordinal) || SurfaceOfReturnUrl(target) is not null ? target : null;

    /// <summary>The card's return target: itself on the security surface, or its original anchor on My profile.</summary>
    public static string SecurityReturnTarget(string? surface, string card) =>
        $"{(surface == Ship.Core.Dock.DockProtocol.SurfaceNames.AccountSecurity ? SurfacePath(surface) : "/me")}#{card}";

    /// <summary>The sign-in URL for a card that needs a fresh sign-in, including the place to return to.</summary>
    public static string ReauthenticationUrl(string error, string target) =>
        $"{Auth.ShipAuthentication.SignInPath}?error={Uri.EscapeDataString(error)}&returnUrl={Uri.EscapeDataString(target)}";

    /// <summary>Only a surface target or the fixed popup completion address is carried by the sign-in steps; ordinary sign-in keeps its existing paths.</summary>
    public static string WithSurfaceReturn(string path, string? target) =>
        SafeSurfaceReturn(target) is not null
            ? $"{path}{(path.Contains('?', StringComparison.Ordinal) ? "&" : "?")}returnUrl={Uri.EscapeDataString(target!)}"
            : path;

    /// <summary>Whether this sign-in or launcher page belongs to a surface, without trusting a separate surface parameter.</summary>
    public static string? SignInSurface(Microsoft.AspNetCore.Http.HttpRequest request, Microsoft.AspNetCore.Http.HttpContext context)
    {
        var path = request.Path.Value?.TrimEnd('/');
        if (path == LauncherPath)
        {
            var page = request.Query[LauncherPageParameter].ToString();
            var end = page.IndexOf('?');
            if (end < 0 || !IsSignInPage(page[..end]))
            {
                return null;
            }

            return Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(page[end..]).TryGetValue("returnUrl", out var value)
                ? SurfaceOfReturnUrl(value.ToString())
                : null;
        }

        if (string.Equals(path, Auth.ShipAuthentication.SignInPath, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, Auth.SecondFactorSignIn.RecoveryCodesPath, StringComparison.OrdinalIgnoreCase))
        {
            return SurfaceOfReturnUrl(request.Query["returnUrl"].ToString());
        }

        if (string.Equals(path, Auth.SecondFactorSignIn.CodePath, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, Auth.SecondFactorSignIn.SetupPath, StringComparison.OrdinalIgnoreCase))
        {
            return SurfaceOfReturnUrl(request.Query["returnUrl"].ToString()) ?? SurfaceOfReturnUrl(Auth.SecondFactorSignIn.ReadPending(context)?.ReturnUrl);
        }

        return null;
    }

    private static bool IsSignInPage(string path) =>
        string.Equals(path, Auth.ShipAuthentication.SignInPath, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(path, Auth.SecondFactorSignIn.CodePath, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(path, Auth.SecondFactorSignIn.SetupPath, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(path, Auth.SecondFactorSignIn.RecoveryCodesPath, StringComparison.OrdinalIgnoreCase);

    /// <summary>The approval form's fields besides the protocol's own parameters.</summary>
    public const string DecisionField = "decision";

    public const string Allow = "allow";
    public const string Deny = "deny";
    public const string ConsoleField = "console";
    public const string AccountField = "account";

    /// <summary>"Everything works inside" the portal; only counts with the console and account pages ticked too.</summary>
    public const string FullAppField = "full";

    /// <summary>Sent when the page offered <see cref="FullAppField"/> (the broker knows the setting), so unticked means off.</summary>
    public const string FullAppOfferedField = "fullOffered";

    /// <summary>One checkbox per capability the admin approves (its value is the token).</summary>
    public const string ApproveField = "approve";

    /// <summary>One checkbox per surface the admin approves (its value is the surface name).</summary>
    public const string SurfaceField = "surface";

    /// <summary>The pairing URL's optional list of browser features the host will delegate to the frame (Dock 1.1 §10).</summary>
    public const string PermissionsParameter = "permissions";
    public const string DirectoryField = "directory";

    /// <summary>"Always open SHIP inside" this portal, and SHIP's tab there (<see cref="OpenInPortal"/>).</summary>
    public const string OpenInsideField = "openInside";

    public const string TabField = "tab";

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
