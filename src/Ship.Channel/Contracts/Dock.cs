namespace Ship.Channel;

/// <summary>Operations for docking SHIP into a home portal (the Dock protocol, OwnWaters-Dock protocol.md).</summary>
public static class DockOperations
{
    /// <summary>No payload → <see cref="DockHostsResult"/>. Anonymous: the portal needs it for every framed page's CSP.</summary>
    public const string GetHosts = "dock.hosts";
}

/// <summary>The home portals (Dock hosts) paired with SHIP in the broker policy's <c>Dock</c> section.</summary>
public sealed record DockHostsResult(IReadOnlyList<DockHostGrant> Hosts);

/// <summary>What SHIP allows one Dock host.</summary>
/// <param name="Origin">The host's canonical origin.</param>
/// <param name="Capabilities">The Dock capabilities SHIP approved for it.</param>
/// <param name="DirectorySearch">Whether its search may cover the directory (users, groups, devices), not only SHIP's pages.</param>
/// <param name="AllowConsole">Whether it may show the admin console (and the helpdesk), within <c>Ship__Hosting__FrameScope</c>.</param>
/// <param name="AccountPages">
/// Whether it may show the pages that take a password (sign-in, change, forgot, register, set) and, with
/// <paramref name="AllowConsole"/>, the admin pages that set someone else's password and most of Settings. Missing means false.
/// </param>
public sealed record DockHostGrant(string Origin, string Name, IReadOnlyList<string> Capabilities, bool DirectorySearch, bool AllowConsole, bool AccountPages = false)
{
    /// <summary>The surfaces SHIP approved for it (Dock 1.1 §8.3), which count only with the <c>surfaces</c> capability. Missing means none.</summary>
    public IReadOnlyList<string> Surfaces { get; init; } = [];
}
