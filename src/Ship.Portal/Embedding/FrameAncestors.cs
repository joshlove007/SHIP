using Ship.Portal.Hosting;

namespace Ship.Portal.Embedding;

/// <summary>Which pages a home portal may show in a frame (<c>Ship__Hosting__FrameScope</c>): a ceiling over every host.</summary>
public enum FrameScope
{
    /// <summary>Every page a host was allowed (the default).</summary>
    All,

    /// <summary>Only what everyone uses for themselves; the admin console and the helpdesk only open top-level.</summary>
    SelfService,
}

/// <summary>
/// Who may show SHIP in a frame, and the Content-Security-Policy that says so for each page: the origins in
/// <c>Ship__Hosting__FrameAncestors</c> plus the paired Dock hosts (<see cref="DockHosts"/>). The admin console only for
/// hosts allowed it (and only with FrameScope=All); Settings, the setup wizard, delegation and BitLocker key search only in
/// SHIP's own window; pairing and the pages that take a password never in any frame.
/// </summary>
internal sealed class FrameAncestors
{
    private readonly IReadOnlyList<string> _configured;
    private readonly DockHosts _hosts;
    private readonly Lock _gate = new();
    private (IReadOnlyList<Ship.Channel.DockHostGrant> Hosts, Policies Value)? _cache;

    /// <exception cref="InvalidOperationException">A configured origin isn't a bare http(s) origin.</exception>
    public FrameAncestors(PortalHostingOptions options, DockHosts hosts)
    {
        ArgumentNullException.ThrowIfNull(options);
        _configured = [.. options.FrameAncestors.Select(SecurityHeaders.NormalizeOrigin).Distinct(StringComparer.OrdinalIgnoreCase)];
        _hosts = hosts;
        Scope = options.FrameScope;
    }

    public FrameScope Scope { get; }

    /// <summary>The origins from <c>Ship__Hosting__FrameAncestors</c>, which only the container's settings change.</summary>
    public IReadOnlyList<string> Configured => _configured;

    /// <summary>Every origin that may frame SHIP's self-service pages.</summary>
    public IReadOnlyList<string> Origins => Current.All;

    /// <summary>The origins that may frame the admin console and the helpdesk too (none with FrameScope=SelfService).</summary>
    public IReadOnlyList<string> ConsoleOrigins => Current.Console;

    /// <summary>Whether anything besides SHIP itself may frame it.</summary>
    public bool AllowsFraming => Origins.Count > 0;

    /// <summary>Waits briefly for a current list of paired hosts, for a page about to be framed.</summary>
    public Task EnsureFreshAsync(CancellationToken cancellationToken) => _hosts.EnsureFreshAsync(TimeSpan.FromSeconds(2), cancellationToken);

    /// <summary>The policy for the page at <paramref name="path"/>.</summary>
    public string ContentSecurityPolicyFor(string path)
    {
        var current = Current;
        // Pairing and every page that takes a password: never in a frame, not even SHIP's own (Dock §13.3).
        return path.StartsWith(DockRoutes.PairingPath, StringComparison.OrdinalIgnoreCase) || FramePaths.TakesPassword(path) ? current.None
            : FramePaths.IsTopLevelOnly(path) ? current.SelfOnly
            : FramePaths.IsConsole(path) ? current.ConsolePolicy
            : current.Policy;
    }

    private Policies Current
    {
        get
        {
            var hosts = _hosts.Current;
            lock (_gate)
            {
                if (_cache is { } cache && ReferenceEquals(cache.Hosts, hosts))
                {
                    return cache.Value;
                }

                IReadOnlyList<string> all = [.. _configured.Concat(hosts.Select(host => host.Origin)).Distinct(StringComparer.OrdinalIgnoreCase)];
                // Origins configured on the container framed every page before pairing existed; FrameScope is their ceiling too.
                IReadOnlyList<string> console = Scope == FrameScope.SelfService
                    ? []
                    : [.. _configured.Concat(hosts.Where(host => host.AllowConsole).Select(host => host.Origin)).Distinct(StringComparer.OrdinalIgnoreCase)];
                var value = new Policies(
                    all,
                    console,
                    SecurityHeaders.BuildContentSecurityPolicy(all),
                    SecurityHeaders.BuildContentSecurityPolicy(console),
                    SecurityHeaders.BuildContentSecurityPolicy([]),
                    SecurityHeaders.BuildContentSecurityPolicy([], framingNone: true));
                _cache = (hosts, value);
                return value;
            }
        }
    }

    private sealed record Policies(
        IReadOnlyList<string> All, IReadOnlyList<string> Console, string Policy, string ConsolePolicy, string SelfOnly, string None);
}
