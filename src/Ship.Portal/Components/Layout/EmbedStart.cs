namespace Ship.Portal.Components.Layout;

/// <summary>
/// How a page was asked for: <see cref="Framed"/> when a host allowed to show SHIP asked for it in a frame
/// (<c>Sec-Fetch-Dest: iframe</c>), so it renders without SHIP's own top bar from the first byte.
/// </summary>
/// <param name="ConsoleAllowed">
/// The frame was opened on an admin console or helpdesk page, which the browser only shows to hosts allowed the console
/// (the CSP says so), so the console works in this frame. Otherwise console pages first check who the host is (frame.js).
/// </param>
internal sealed record EmbedStart(bool Framed, bool ConsoleAllowed = false);
