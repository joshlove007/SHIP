using Ship.Channel;
using Ship.Core.Dock;
using Ship.Portal.Broker;

namespace Ship.Portal.Embedding;

/// <summary>
/// The home portals paired with SHIP (the broker policy's <c>Dock</c> section), as the portal applies them: kept for
/// <see cref="Fresh"/> and asked for again in the background, one request at a time. An answer that can't be had keeps the
/// last good list for at most <see cref="MaxStale"/>, then nothing is paired: framing only ever gets narrower when the broker
/// can't say. Entries that aren't a canonical origin, and capabilities SHIP doesn't know, are dropped.
/// </summary>
internal sealed partial class DockHosts(BrokerClient broker, TimeProvider time, ILogger<DockHosts> logger)
{
    public static readonly TimeSpan Fresh = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan MaxStale = TimeSpan.FromMinutes(5);

    private readonly Lock _gate = new();
    private IReadOnlyList<DockHostGrant> _hosts = [];
    private DateTimeOffset _fetched = DateTimeOffset.MinValue;
    private DateTimeOffset _tried = DateTimeOffset.MinValue;
    private Task? _refresh;
    private bool _failing;

    /// <summary>Raised when the list changed.</summary>
    public event Action? Changed;

    /// <summary>The paired hosts now, without waiting; asks the broker again in the background when the list is old.</summary>
    public IReadOnlyList<DockHostGrant> Current
    {
        get
        {
            var now = time.GetUtcNow();
            lock (_gate)
            {
                if (now - _tried >= Fresh)
                {
                    StartRefresh();
                }

                return now - _fetched <= MaxStale ? _hosts : [];
            }
        }
    }

    /// <summary>The grants for <paramref name="origin"/>, or null when it isn't paired.</summary>
    public DockHostGrant? Find(string? origin) =>
        origin is null ? null : Current.FirstOrDefault(host => string.Equals(host.Origin, origin, StringComparison.Ordinal));

    /// <summary>Waits (at most <paramref name="wait"/>) for a list fetched recently, for a request that needs an answer now.</summary>
    public async Task EnsureFreshAsync(TimeSpan wait, CancellationToken cancellationToken)
    {
        Task refresh;
        lock (_gate)
        {
            if (time.GetUtcNow() - _fetched < Fresh)
            {
                return;
            }

            refresh = StartRefresh();
        }

        try
        {
            await refresh.WaitAsync(wait, cancellationToken);
        }
        catch (TimeoutException)
        {
            // The request goes ahead with what's known; the refresh carries on.
        }
    }

    /// <summary>
    /// Reads the list again after a pairing changed it: a read already running may have started before the change, so it's
    /// waited for and then a new one is made.
    /// </summary>
    public async Task RefreshNowAsync()
    {
        Task? running;
        lock (_gate)
        {
            running = _refresh;
        }

        if (running is not null)
        {
            await running;
        }

        Task fresh;
        lock (_gate)
        {
            fresh = _refresh ??= Task.Run(RefreshAsync);
            _tried = time.GetUtcNow();
        }

        await fresh;
    }

    // Called under the lock. Task.Run so the refresh never finishes inside it.
    private Task StartRefresh()
    {
        _tried = time.GetUtcNow();
        return _refresh ??= Task.Run(RefreshAsync);
    }

    private async Task RefreshAsync()
    {
        try
        {
            var result = await broker.CallAsync<DockHostsResult>(DockOperations.GetHosts, null, CancellationToken.None);
            if (result.Value is not { } value)
            {
                // Once per outage, not every 30 seconds.
                if (!_failing)
                {
                    _failing = true;
                    LogUnavailable(logger, result.ErrorCode ?? BrokerErrorCodes.BrokerError);
                }

                return;
            }

            _failing = false;

            IReadOnlyList<DockHostGrant> hosts =
            [
                .. value.Hosts
                    .Where(host => host is not null && DockOrigin.Parse(host.Origin) == host.Origin)
                    .DistinctBy(host => host.Origin, StringComparer.Ordinal)
                    .Select(host => host with
                    {
                        Name = host.Name ?? string.Empty,
                        Capabilities = [.. (host.Capabilities ?? []).Where(DockProtocol.Capabilities.All.Contains).Distinct(StringComparer.Ordinal)],
                        Surfaces = [.. (host.Surfaces ?? []).Where(DockProtocol.SurfaceNames.All.Contains).Distinct(StringComparer.Ordinal)],
                        // A tab that isn't a plain path on the host never sends anyone anywhere.
                        OpenInside = host.OpenInside && DockTab.IsValid(host.Tab ?? DockTab.Default),
                        Tab = DockTab.IsValid(host.Tab) ? host.Tab : DockTab.Default,
                    }),
            ];
            bool changed;
            lock (_gate)
            {
                changed = !hosts.SequenceEqual(_hosts, GrantComparer.Instance);
                _hosts = hosts;
                _fetched = time.GetUtcNow();
            }

            if (changed)
            {
                Changed?.Invoke();
            }
        }
        finally
        {
            lock (_gate)
            {
                _refresh = null;
            }
        }
    }

    [LoggerMessage(EventId = 8025, Level = LogLevel.Warning, Message = "The paired home portals couldn't be read from the broker ({Reason}); the last list read stays in use for at most five minutes.")]
    private static partial void LogUnavailable(ILogger logger, string reason);

    private sealed class GrantComparer : IEqualityComparer<DockHostGrant>
    {
        public static readonly GrantComparer Instance = new();

        public bool Equals(DockHostGrant? x, DockHostGrant? y) =>
            x is not null && y is not null && x.Origin == y.Origin && x.Name == y.Name && x.DirectorySearch == y.DirectorySearch &&
            x.AllowConsole == y.AllowConsole && x.AccountPages == y.AccountPages && x.FullApp == y.FullApp && x.SecurityPhrase == y.SecurityPhrase &&
            x.ShowSecurityPhrase == y.ShowSecurityPhrase && x.Capabilities.SequenceEqual(y.Capabilities) &&
            x.Surfaces.SequenceEqual(y.Surfaces) && x.OpenInside == y.OpenInside && x.Tab == y.Tab;

        public int GetHashCode(DockHostGrant obj) => obj.Origin.GetHashCode(StringComparison.Ordinal);
    }
}
