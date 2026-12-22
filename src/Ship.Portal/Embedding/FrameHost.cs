using Ship.Portal.Components.Layout;

namespace Ship.Portal.Embedding;

/// <summary>
/// The home portal this live page (one Blazor circuit) is framed by, and what SHIP allows it. Known from the page's CSP when
/// that names one host (<see cref="EmbedStart.HostOrigin"/>), or else from the Dock welcome the browser saw (frame.js tells
/// the page the welcome's <c>event.origin</c>, which only a paired host can send). Used for what the page offers inside the
/// frame and for the audit trail; the CSP still decides which host can show each page at all.
/// </summary>
internal sealed class FrameHost(DockHosts hosts, FrameAncestors ancestors)
{
    private string? _checked;
    private string? _welcomed;

    /// <summary>Raised when a Dock welcome named the host.</summary>
    public event Action? Changed;

    /// <summary>The host's origin, when known.</summary>
    public string? Origin => _checked ?? _welcomed;

    /// <summary>The host is known to be allowed the admin console.</summary>
    public bool Console => Origin is { } origin && ancestors.ConsoleOrigins.Contains(origin, StringComparer.Ordinal);

    /// <summary>The host is known to be allowed the account and password pages.</summary>
    public bool AccountPages => Origin is { } origin && ancestors.AccountOrigins.Contains(origin, StringComparer.Ordinal);

    /// <summary>The host is known to be allowed both the console and the account and password pages.</summary>
    public bool AccountConsole => Origin is { } origin && ancestors.AccountConsoleOrigins.Contains(origin, StringComparer.Ordinal);

    /// <summary>The page was asked for in a frame whose CSP names one host: that's the host.</summary>
    public void Start(EmbedStart? embed)
    {
        if (embed is { Framed: true, HostOrigin: { } origin })
        {
            _checked ??= origin;
        }
    }

    /// <summary>A paired host welcomed the page (from frame.js). Ignored for an origin that isn't paired, or once the CSP named one.</summary>
    public bool Welcomed(string? origin)
    {
        if (_checked is not null || hosts.Find(origin) is not { } host || _welcomed == host.Origin)
        {
            return false;
        }

        _welcomed = host.Origin;
        Changed?.Invoke();
        return true;
    }
}
