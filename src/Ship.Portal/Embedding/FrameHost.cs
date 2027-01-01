using Ship.Portal.Components.Layout;

namespace Ship.Portal.Embedding;

/// <summary>What the frame's host must still be allowed when a change is sent, after every dialog.</summary>
internal enum FramedGrant
{
    /// <summary>It may still frame SHIP: a person's changes to their own account.</summary>
    Framing,

    /// <summary>The admin console and the helpdesk.</summary>
    Console,

    /// <summary>Both the console and the account and password pages: other people's passwords and Settings.</summary>
    AccountConsole,

    /// <summary>Everything works inside it: dangerous changes.</summary>
    Everything,
}

/// <summary>
/// The home portal this live page (one Blazor circuit) is framed by, and what SHIP allows it now. Dock 1.1 §12.2: whether a
/// sensitive action runs inside the frame is decided by the origin of the <c>dock:welcome</c> the page received (frame.js
/// passes on its <c>event.origin</c>, which only a paired host can send and the browser sets), checked against the pairings
/// as they are now, so a host that lost the option loses it in open pages too. Until a welcome arrives, or for any other
/// host, actions keep SHIP's top-level behavior. The CSP still decides which host can show each page at all, and the host
/// it names (<see cref="EmbedStart.HostOrigin"/>) is also kept for the audit trail.
/// </summary>
internal sealed class FrameHost(DockHosts hosts, FrameAncestors ancestors)
{
    private string? _checked;
    private string? _welcomed;

    /// <summary>Raised when a Dock welcome named the host.</summary>
    public event Action? Changed;

    /// <summary>The host the page's CSP named, checked by the server (never what the browser said), or null.</summary>
    public string? CheckedOrigin => _checked;

    /// <summary>The host's origin as far as it's known (the CSP's, else the welcome's), for the audit trail.</summary>
    public string? Origin => _checked ?? _welcomed;

    /// <summary>The origin of the welcome this page received, or null before one (or when it contradicted the CSP).</summary>
    public string? WelcomedOrigin => _welcomed;

    /// <summary>The welcoming host is allowed the admin console now.</summary>
    public bool Console => _welcomed is { } origin && ancestors.ConsoleOrigins.Contains(origin, StringComparer.Ordinal);

    /// <summary>
    /// Whether the host may still show the admin console now: the known host (the CSP's, else the welcome's) is still allowed
    /// it, or, while no host is known (a portal that sends no welcome), some host still is, as the page's CSP required.
    /// </summary>
    public bool StillConsole => Origin is { } origin ? ancestors.ConsoleOrigins.Contains(origin, StringComparer.Ordinal) : ancestors.ConsoleOrigins.Count > 0;

    /// <summary>The welcoming host is allowed the account and password pages now.</summary>
    public bool AccountPages => _welcomed is { } origin && ancestors.AccountOrigins.Contains(origin, StringComparer.Ordinal);

    /// <summary>The welcoming host is allowed both the console and the account and password pages now.</summary>
    public bool AccountConsole => _welcomed is { } origin && ancestors.AccountConsoleOrigins.Contains(origin, StringComparer.Ordinal);

    /// <summary>Everything works inside the welcoming host now (both grants and <c>FullApp</c>).</summary>
    public bool FullApp => _welcomed is { } origin && ancestors.FullAppOrigins.Contains(origin, StringComparer.Ordinal);

    /// <summary>
    /// Whether the host still has <paramref name="grant"/>, with the pairings read again: for right before a change is sent,
    /// after the last dialog.
    /// </summary>
    public async Task<bool> StillAsync(FramedGrant grant)
    {
        await hosts.RefreshNowAsync();
        return grant switch
        {
            FramedGrant.Framing => Origin is { } origin ? ancestors.Origins.Contains(origin, StringComparer.OrdinalIgnoreCase) : ancestors.Origins.Count > 0,
            FramedGrant.Console => StillConsole,
            FramedGrant.AccountConsole => AccountConsole,
            _ => FullApp,
        };
    }

    /// <summary>The page was asked for in a frame whose CSP names one host: that's the host.</summary>
    public void Start(EmbedStart? embed)
    {
        if (embed is { Framed: true, HostOrigin: { } origin })
        {
            _checked ??= origin;
        }
    }

    /// <summary>
    /// A paired host welcomed the page (from frame.js). Ignored for an origin that isn't paired, one that isn't the host the
    /// page's CSP named, or a second welcome from another host.
    /// </summary>
    public bool Welcomed(string? origin)
    {
        if (hosts.Find(origin) is not { } host || (_checked is not null && _checked != host.Origin) || _welcomed is not null)
        {
            return false;
        }

        _welcomed = host.Origin;
        Changed?.Invoke();
        return true;
    }
}
