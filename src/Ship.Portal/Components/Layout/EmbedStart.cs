namespace Ship.Portal.Components.Layout;

/// <summary>
/// How a page was asked for: <see cref="Framed"/> when a host allowed to show SHIP asked for it in a frame
/// (<c>Sec-Fetch-Dest: iframe</c>), so it renders without SHIP's own top bar from the first byte.
/// </summary>
/// <param name="ConsoleAllowed">
/// The page's CSP lets in only hosts allowed the console (an admin console or helpdesk page, or a page whose frame said it's
/// in one of them), so the console works in this frame. Otherwise console pages first check who the host is (frame.js).
/// </param>
/// <param name="AccountAllowed">The same for the account and password pages: only hosts allowed them can show this frame.</param>
/// <param name="AccountConsoleAllowed">The same for hosts allowed both: pages that set someone else's password, and most of Settings.</param>
/// <param name="HostOrigin">The one host that can show this frame, when the CSP names just one (for the audit trail).</param>
/// <param name="FullAppAllowed">The same for hosts where everything works: the Settings that change trust, delegation, imports and setup.</param>
internal sealed record EmbedStart(
    bool Framed, bool ConsoleAllowed = false, bool AccountAllowed = false, bool AccountConsoleAllowed = false, string? HostOrigin = null,
    bool FullAppAllowed = false);
