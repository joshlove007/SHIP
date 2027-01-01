using System.Collections.Concurrent;
using System.Security.Claims;
using Ship.Core.Dock;
using Ship.Portal.Broker;

namespace Ship.Portal.Embedding;

/// <summary>
/// The last valid <c>welcome.host.tab</c> each paired host sent (Dock §9.1), kept in memory for the approval page and dropped
/// as soon as the host is no longer paired. A tab is only ever a path joined onto its own host's origin, shown as escaped text
/// next to that origin, and never used to decide anything.
/// </summary>
internal sealed class HostTabs
{
    private const int MaxHosts = 64;

    private readonly ConcurrentDictionary<string, string> _tabs = new(StringComparer.Ordinal);
    private readonly DockHosts _hosts;

    public HostTabs(DockHosts hosts)
    {
        _hosts = hosts;
        hosts.Changed += Prune;
    }

    /// <summary>Keeps the tab a paired host's welcome gave when it's valid as sent (no guessing), and returns it; else null.</summary>
    public string? Remember(string origin, string? sent)
    {
        if (_hosts.Find(origin) is null || !DockTab.IsValid(sent) || (_tabs.Count >= MaxHosts && !_tabs.ContainsKey(origin)))
        {
            return null;
        }

        _tabs[origin] = sent!;
        return sent;
    }

    /// <summary>The last valid tab this paired host's welcome gave, or null (never for a host that isn't paired now).</summary>
    public string? Find(string origin) => _hosts.Find(origin) is not null && _tabs.TryGetValue(origin, out var tab) ? tab : null;

    // Unpaired, or paired again under another origin: what it said no longer counts.
    private void Prune()
    {
        foreach (var origin in _tabs.Keys.Where(origin => _hosts.Find(origin) is null))
        {
            _tabs.TryRemove(origin, out _);
        }
    }
}

/// <summary>What a Dock welcome's tab does, for the live page that received it (FramedBar).</summary>
internal sealed class WelcomeTab(HostTabs tabs, DockHosts hosts, AdminClient admin, DockPairing pairing, FrameHost frame)
{
    /// <summary>
    /// A Dock welcome reached this live page (FramedBar or SurfaceBridge, from frame.js): the host is taken as FrameHost
    /// decides, and its tab only for the host the page's CSP named and the welcome matched (never what the browser said alone).
    /// </summary>
    public async Task WelcomedAsync(string? hostOrigin, string? tab, Func<Task<ClaimsPrincipal>> user)
    {
        if (!frame.Welcomed(hostOrigin) || tab is null || frame.CheckedOrigin is not { } origin || origin != frame.WelcomedOrigin)
        {
            return;
        }

        try
        {
            await TakeAsync(await user(), origin, tab, CancellationToken.None);
        }
#pragma warning disable CA1031 // Only a nicety: SHIP's tab stays as it is when it can't be saved now.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
    }

    /// <summary>
    /// Only from an admin, for a host the server already checked (the page's CSP named it and its welcome matched): the tab is
    /// kept for the approval page and, while SHIP's tab there is still the default, saved as SHIP's tab (audited). Says
    /// whether it was saved.
    /// </summary>
    public async Task<bool> TakeAsync(ClaimsPrincipal user, string checkedOrigin, string? sent, CancellationToken cancellationToken)
    {
        if (!DockTab.IsValid(sent) || hosts.Find(checkedOrigin) is not { } host ||
            (await admin.GetCapabilitiesAsync(user, cancellationToken)).Value is not { IsAdmin: true } ||
            tabs.Remember(checkedOrigin, sent) is not { } kept)
        {
            return false;
        }

        return kept != DockTab.Default && host.Tab == DockTab.Default &&
            await pairing.AdoptWelcomeTabAsync(user, checkedOrigin, kept, cancellationToken);
    }
}
