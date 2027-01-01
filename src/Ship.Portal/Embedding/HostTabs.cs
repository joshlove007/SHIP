using System.Collections.Concurrent;
using Ship.Core.Dock;

namespace Ship.Portal.Embedding;

/// <summary>
/// The last valid <c>welcome.host.tab</c> each paired host sent (Dock §9.1), kept in memory for the approval page. A tab is
/// only ever a path joined onto its own host's origin, shown as text next to that origin, and never used to decide anything.
/// </summary>
internal sealed class HostTabs
{
    private const int MaxHosts = 64;

    private readonly ConcurrentDictionary<string, string> _tabs = new(StringComparer.Ordinal);

    /// <summary>Normalizes and checks the tab a paired host's welcome gave; keeps and returns it when valid, else null.</summary>
    public string? Remember(string origin, string? sent)
    {
        var tab = DockTab.Normalize(sent);
        if (string.IsNullOrEmpty(origin) || !DockTab.IsValid(tab) || (_tabs.Count >= MaxHosts && !_tabs.ContainsKey(origin)))
        {
            return null;
        }

        _tabs[origin] = tab;
        return tab;
    }

    /// <summary>The last valid tab this host's welcome gave, or null.</summary>
    public string? Find(string origin) => _tabs.TryGetValue(origin, out var tab) ? tab : null;
}
