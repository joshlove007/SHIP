using Ship.Channel;
using Ship.Core.Dock;
using Ship.Portal.Broker;

namespace Ship.Portal.Embedding;

/// <summary>
/// The home portals paired with SHIP (the broker policy's <c>Dock</c> section), as the portal applies them: kept for
/// <see cref="Fresh"/> and asked for again in the background, one request at a time. An answer that can't be had keeps the
/// last good list for at most <see cref="MaxStale"/>, then nothing is paired: framing only ever gets narrower when the broker
/// can't say. Entries that aren't a canonical origin, and capabilities SHIP doesn't know, are dropped. A read that failed is
/// tried again after a second, then two, four and so on up to <see cref="Fresh"/>, and at once when a broker connects: with
/// nothing read yet, no portal can show SHIP at all. A good list is read again once it's <see cref="RefreshAhead"/> old, by
/// the next request or by <see cref="DockHostsKeeper"/> when there is none, so a page about to be framed doesn't wait for the
/// broker: the <see cref="Fresh"/> bound on a removed pairing still holds, the read just starts before it.
/// </summary>
internal sealed partial class DockHosts
{
    public static readonly TimeSpan Fresh = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan MaxStale = TimeSpan.FromMinutes(5);

    /// <summary>When a good list is read again, early enough that the read is in before it's <see cref="Fresh"/> no more.</summary>
    public static readonly TimeSpan RefreshAhead = TimeSpan.FromSeconds(20);

    private readonly Lock _gate = new();
    private IReadOnlyList<DockHostGrant> _hosts = [];
    private DateTimeOffset _fetched = DateTimeOffset.MinValue;
    private DateTimeOffset _tried = DateTimeOffset.MinValue;
    private Task? _refresh;
    private int _failures;

    private readonly BrokerClient broker;
    private readonly BrokerHub hub;
    private readonly TimeProvider time;
    private readonly ILogger<DockHosts> logger;

    public DockHosts(BrokerClient broker, BrokerHub hub, TimeProvider time, ILogger<DockHosts> logger)
    {
        this.broker = broker;
        this.hub = hub;
        this.time = time;
        this.logger = logger;
        hub.StatusChanged += OnBrokerStatus;
    }

    // How long after the last try the list is asked for again.
    private TimeSpan RetryAfter => _failures == 0 ? RefreshAhead : TimeSpan.FromSeconds(Math.Min(Fresh.TotalSeconds, 1 << Math.Min(_failures - 1, 5)));

    /// <summary>
    /// Starts a read in the background when the list is due one (as <see cref="Current"/> does), for when no request asks:
    /// with a broker connected only, since a read without one fails at once.
    /// </summary>
    public void KeepFresh()
    {
        if (!hub.Status.IsConnected)
        {
            return;
        }

        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (now - _tried >= RetryAfter)
            {
                StartRefresh();
            }
        }
    }

    private void OnBrokerStatus()
    {
        if (hub.Status.IsConnected)
        {
            _ = RefreshNowAsync();
        }
    }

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
                if (now - _tried >= RetryAfter)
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

    /// <summary>
    /// Waits (at most <paramref name="wait"/>) for a list fetched recently, for a request that needs an answer now. Before the
    /// first list, that includes waiting for a broker to connect, as just after the portal starts.
    /// </summary>
    public async Task EnsureFreshAsync(TimeSpan wait, CancellationToken cancellationToken)
    {
        var waited = System.Diagnostics.Stopwatch.StartNew();
        if (NeverFetched && !hub.Status.IsConnected)
        {
            await WaitForBrokerAsync(wait, cancellationToken);
        }

        wait -= waited.Elapsed;
        if (wait < TimeSpan.Zero)
        {
            wait = TimeSpan.Zero;
        }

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
            // A read begun before the broker connected fails however long it's waited for: one more.
            if (NeverFetched && hub.Status.IsConnected)
            {
                lock (_gate)
                {
                    refresh = StartRefresh();
                }

                await refresh.WaitAsync(wait, cancellationToken);
            }
        }
        catch (TimeoutException)
        {
            // The request goes ahead with what's known; the refresh carries on.
        }
    }

    private bool NeverFetched
    {
        get
        {
            lock (_gate)
            {
                return _fetched == DateTimeOffset.MinValue;
            }
        }
    }

    private async Task WaitForBrokerAsync(TimeSpan wait, CancellationToken cancellationToken)
    {
        var connected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Watch()
        {
            if (hub.Status.IsConnected)
            {
                connected.TrySetResult();
            }
        }

        hub.StatusChanged += Watch;
        try
        {
            Watch();
            await connected.Task.WaitAsync(wait, cancellationToken);
        }
        catch (TimeoutException)
        {
            // No broker: the request is answered as with no portal paired.
        }
        finally
        {
            hub.StatusChanged -= Watch;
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
                bool first;
                lock (_gate)
                {
                    first = _failures++ == 0;
                }

                if (first)
                {
                    LogUnavailable(logger, result.ErrorCode ?? BrokerErrorCodes.BrokerError);
                }

                return;
            }

            lock (_gate)
            {
                _failures = 0;
            }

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
