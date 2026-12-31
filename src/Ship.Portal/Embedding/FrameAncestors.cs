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
/// What one page request gets: its Content-Security-Policy, and what the browser then guarantees about the host showing it
/// (the CSP lets in only hosts allowed that much, so a frame that loads at all is in one of them).
/// </summary>
/// <param name="ConsoleAllowed">Only hosts allowed the console can show this page.</param>
/// <param name="AccountAllowed">Only hosts allowed the account and password pages can show it.</param>
/// <param name="AccountConsoleAllowed">Only hosts allowed both can show it.</param>
/// <param name="HostOrigin">The one host that can show it, when there's only one (for the audit trail); otherwise null.</param>
/// <param name="Hinted">The policy names only the host the frame said it's in (<see cref="FrameAncestors.HostHintCookie"/>).</param>
/// <param name="FullAppAllowed">Only hosts where everything works can show this page.</param>
internal sealed record FrameDecision(
    string ContentSecurityPolicy, bool ConsoleAllowed = false, bool AccountAllowed = false, bool AccountConsoleAllowed = false, string? HostOrigin = null,
    bool Hinted = false, bool FullAppAllowed = false);

/// <summary>
/// Who may show SHIP in a frame, and the Content-Security-Policy that says so for each page: the origins in
/// <c>Ship__Hosting__FrameAncestors</c> plus the paired Dock hosts (<see cref="DockHosts"/>). The admin console only for hosts
/// allowed it (and only with FrameScope=All); the pages that take a password only for paired hosts allowed the account and
/// password pages; the pages that set someone else's password and most of Settings only for hosts allowed both; the setup
/// wizard, delegation, BitLocker key search, imports and the Settings that change trust only for hosts where everything works
/// (both, and <c>FullApp</c>); pairing and the sign-in endpoints never in any frame. Each page's CSP lists only the hosts
/// allowed that page.
/// </summary>
/// <remarks>
/// A page a frame loads by itself (a link, a redirect after signing in, frame.js) carries the host the frame found it's in
/// (<see cref="HostHintCookie"/>, from <c>location.ancestorOrigins</c> or the Dock welcome). Its CSP then names that host
/// alone, so the browser refuses the page anywhere else and the page may offer everything that host is allowed. The hint
/// grants nothing by itself: a wrong one only gets the frame refused.
/// </remarks>
internal sealed class FrameAncestors
{
    /// <summary>
    /// The host a frame found it's in, set by frame.js; read only on a frame's own navigations (Sec-Fetch-Site: same-origin).
    /// Over https it's <c>__Host-</c> prefixed like SHIP's own sign-in cookies (<see cref="Hosting.HostCookies"/>).
    /// </summary>
    public const string HostHintCookie = "ship-frame-host";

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

    /// <summary>The paired hosts that may frame the pages that take a password (never one only configured on the container).</summary>
    public IReadOnlyList<string> AccountOrigins => Current.Account;

    /// <summary>The paired hosts that may frame the pages that set someone else's password and most of Settings: allowed both.</summary>
    public IReadOnlyList<string> AccountConsoleOrigins => Current.AccountConsole;

    /// <summary>The paired hosts where everything works: their own pairing allows the console and the account pages, and <c>FullApp</c>.</summary>
    public IReadOnlyList<string> FullAppOrigins => Current.FullApp;

    /// <summary>Whether anything besides SHIP itself may frame it.</summary>
    public bool AllowsFraming => Origins.Count > 0;

    /// <summary>The paired hosts that may show a surface now (Dock 1.1 §8.3): granted it, and for the admin surfaces the console too.</summary>
    public IReadOnlyList<string> SurfaceOrigins(string surface) => Current.SurfaceOrigins(surface);

    /// <summary>Waits briefly for a current list of paired hosts, for a page about to be framed.</summary>
    public Task EnsureFreshAsync(CancellationToken cancellationToken) => _hosts.EnsureFreshAsync(TimeSpan.FromSeconds(2), cancellationToken);

    /// <summary>The policy a frame gets for the page at <paramref name="path"/> when nothing says which host shows it.</summary>
    public string ContentSecurityPolicyFor(string path) => Decide(path, null).ContentSecurityPolicy;

    /// <summary>
    /// What this request gets. Only a nested request the frame made itself (Sec-Fetch-Site: same-origin) is read for the host
    /// hint: a host's own load of its frame never is, so a hint left by another portal's frame can't get in its way.
    /// </summary>
    public FrameDecision DecideFor(Microsoft.AspNetCore.Http.HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var nested = FramePaths.IsNested(request);
        var hint = nested && string.Equals(request.Headers["Sec-Fetch-Site"].ToString(), "same-origin", StringComparison.OrdinalIgnoreCase)
            ? HintOf(request.Cookies[HostHintCookie])
            : null;
        return Decide(request.Path.Value ?? "/", hint, nested);
    }

    /// <summary>
    /// The decision for the page at <paramref name="path"/>, shown by <paramref name="hint"/> when that's a host allowed it.
    /// A request that doesn't say it's for a frame (<paramref name="nested"/> false: a top-level load, or a browser that sends
    /// no Sec-Fetch-Dest) never lets a host frame the pages that take a password or set someone else's: without the header
    /// the page wouldn't know it's framed, so it would show without the click guard and step-up.
    /// </summary>
    internal FrameDecision Decide(string path, string? hint, bool nested = true)
    {
        var current = Current;
        var page = FramePaths.ClassOf(path);
        if (!nested && page is FrameClass.Account)
        {
            return new FrameDecision(current.None);
        }

        if (!nested && page is FrameClass.AccountConsole or FrameClass.FullApp)
        {
            return new FrameDecision(current.SelfOnly);
        }

        // A surface page (Dock 1.1 §8.3): only the hosts granted that surface (admin ones: and the console), whatever the hint.
        if (DockRoutes.SurfaceOf(path) is { } surface)
        {
            var granted = current.SurfaceOrigins(surface);
            static string? Only(IReadOnlyList<string> origins) => origins.Count == 1 ? origins[0] : null;
            return new FrameDecision(current.SurfacePolicy(surface), ConsoleAllowed: Ship.Core.Dock.DockProtocol.SurfaceNames.NeedsConsole(surface) && granted.Count > 0,
                HostOrigin: Only(granted));
        }

        // Pairing and the sign-in endpoints: never in a frame, not even SHIP's own (Dock §13.3).
        if (page == FrameClass.Never)
        {
            return new FrameDecision(current.None);
        }

        if (hint is not null && current.All.Contains(hint, StringComparer.Ordinal))
        {
            var console = current.Console.Contains(hint, StringComparer.Ordinal);
            var account = current.Account.Contains(hint, StringComparer.Ordinal);
            var both = current.AccountConsole.Contains(hint, StringComparer.Ordinal);
            var full = current.FullApp.Contains(hint, StringComparer.Ordinal);
            if (page switch
                {
                    FrameClass.Console => console,
                    FrameClass.Account => account,
                    FrameClass.AccountConsole => both,
                    FrameClass.FullApp => full,
                    _ => true,
                })
            {
                return new FrameDecision(current.OnlyFor(hint), console, account, both, hint, Hinted: true, FullAppAllowed: full);
            }
        }

        static string? Single(IReadOnlyList<string> origins) => origins.Count == 1 ? origins[0] : null;
        return page switch
        {
            FrameClass.Console => new FrameDecision(current.ConsolePolicy, current.Console.Count > 0, HostOrigin: Single(current.Console)),
            FrameClass.Account => current.Account.Count > 0
                ? new FrameDecision(current.AccountPolicy, AccountAllowed: true, HostOrigin: Single(current.Account))
                : new FrameDecision(current.None),
            FrameClass.AccountConsole => current.AccountConsole.Count > 0
                ? new FrameDecision(current.AccountConsolePolicy, true, true, true, Single(current.AccountConsole))
                : new FrameDecision(current.SelfOnly),
            FrameClass.FullApp => current.FullApp.Count > 0
                ? new FrameDecision(current.FullAppPolicy, true, true, true, Single(current.FullApp), FullAppAllowed: true)
                : new FrameDecision(current.SelfOnly),
            _ => new FrameDecision(current.Policy, HostOrigin: Single(current.All)),
        };
    }

    /// <summary>
    /// Whether the browser would refuse the frame <paramref name="decision"/>'s page and leave it blank: an admin page that no
    /// host may frame, or not the host showing it (as the frame's hint or the Referer of the host's own load says). Such a
    /// request gets the page that offers SHIP's own window instead. A wrong answer here only shows that offer: it grants
    /// nothing.
    /// </summary>
    public bool WouldBeBlank(Microsoft.AspNetCore.Http.HttpRequest request, FrameDecision decision)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(decision);
        var path = request.Path.Value ?? "/";
        if (!FramePaths.IsAdminPage(path))
        {
            return false;
        }

        var current = Current;
        var allowed = FramePaths.ClassOf(path) switch
        {
            FrameClass.Console => current.Console,
            FrameClass.AccountConsole => current.AccountConsole,
            FrameClass.FullApp => current.FullApp,
            _ => null,
        };
        // With nobody else allowed to frame SHIP, the offer couldn't show either.
        if (allowed is null || decision.Hinted || current.All.Count == 0)
        {
            return false;
        }

        if (allowed.Count == 0)
        {
            return true;
        }

        var host = Uri.TryCreate(request.Headers.Referer.ToString(), UriKind.Absolute, out var referer) ? referer.GetLeftPart(UriPartial.Authority) : null;
        if (host is null || !current.All.Contains(host, StringComparer.OrdinalIgnoreCase))
        {
            // A load the frame made itself (a reload of one, say) names SHIP there; its hint says which host it's in.
            host = string.Equals(request.Headers["Sec-Fetch-Site"].ToString(), "same-origin", StringComparison.OrdinalIgnoreCase)
                ? HintOf(request.Cookies[HostHintCookie])
                : null;
        }

        return host is not null && current.All.Contains(host, StringComparer.OrdinalIgnoreCase) && !allowed.Contains(host, StringComparer.OrdinalIgnoreCase);
    }

    // An origin exactly as browsers write it, or nothing.
    private static string? HintOf(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > Ship.Core.Dock.DockOrigin.MaxLength * 3)
        {
            return null;
        }

        string text;
        try
        {
            text = Uri.UnescapeDataString(value);
        }
        catch (UriFormatException)
        {
            return null;
        }

        return Uri.TryCreate(text, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp) &&
               uri.GetLeftPart(UriPartial.Authority) == text
            ? text
            : null;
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
                // Only a paired host an admin allowed them: an origin configured on the container never gets the password pages.
                IReadOnlyList<string> account = [.. hosts.Where(host => host.AccountPages).Select(host => host.Origin).Distinct(StringComparer.OrdinalIgnoreCase)];
                IReadOnlyList<string> both = [.. account.Where(origin => console.Contains(origin, StringComparer.OrdinalIgnoreCase))];
                // Everything works only where the pairing itself has both grants: never through a configured origin.
                IReadOnlyList<string> full = Scope == FrameScope.SelfService
                    ? []
                    : [.. hosts.Where(host => host.FullApp && host.AllowConsole && host.AccountPages).Select(host => host.Origin).Distinct(StringComparer.OrdinalIgnoreCase)];
                // Each surface: the paired hosts granted the surfaces capability and that surface; the admin ones also need the console.
                var surfaces = Ship.Core.Dock.DockProtocol.SurfaceNames.All.ToDictionary(
                    name => name,
                    name => (IReadOnlyList<string>)[.. hosts
                        .Where(host => host.Capabilities.Contains(Ship.Core.Dock.DockProtocol.Capabilities.Surfaces) && host.Surfaces.Contains(name) &&
                                       (!Ship.Core.Dock.DockProtocol.SurfaceNames.NeedsConsole(name) || console.Contains(host.Origin, StringComparer.OrdinalIgnoreCase)))
                        .Select(host => host.Origin)
                        .Distinct(StringComparer.OrdinalIgnoreCase)],
                    StringComparer.Ordinal);
                var value = new Policies(
                    all,
                    console,
                    account,
                    both,
                    full,
                    SecurityHeaders.BuildContentSecurityPolicy(all),
                    SecurityHeaders.BuildContentSecurityPolicy(console),
                    SecurityHeaders.BuildContentSecurityPolicy(account),
                    SecurityHeaders.BuildContentSecurityPolicy(both),
                    SecurityHeaders.BuildContentSecurityPolicy(full),
                    SecurityHeaders.BuildContentSecurityPolicy([]),
                    SecurityHeaders.BuildContentSecurityPolicy([], framingNone: true),
                    surfaces);
                _cache = (hosts, value);
                return value;
            }
        }
    }

    private sealed record Policies(
        IReadOnlyList<string> All,
        IReadOnlyList<string> Console,
        IReadOnlyList<string> Account,
        IReadOnlyList<string> AccountConsole,
        IReadOnlyList<string> FullApp,
        string Policy,
        string ConsolePolicy,
        string AccountPolicy,
        string AccountConsolePolicy,
        string FullAppPolicy,
        string SelfOnly,
        string None,
        IReadOnlyDictionary<string, IReadOnlyList<string>> Surfaces)
    {
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _surfacePolicies = new(StringComparer.Ordinal);

        /// <summary>The hosts that may show <paramref name="surface"/> now.</summary>
        public IReadOnlyList<string> SurfaceOrigins(string surface) => Surfaces.TryGetValue(surface, out var origins) ? origins : [];

        public string SurfacePolicy(string surface) =>
            _surfacePolicies.GetOrAdd(surface, name => SecurityHeaders.BuildContentSecurityPolicy(SurfaceOrigins(name)));

        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _single = new(StringComparer.Ordinal);

        // One per known origin at most, so this stays as small as the list of hosts.
        public string OnlyFor(string origin) => _single.GetOrAdd(origin, value => SecurityHeaders.BuildContentSecurityPolicy([value]));
    }
}
