using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Ship.Broker.Core.Alerts;
using Ship.Broker.Core.PushChannels;
using Ship.Channel;

namespace Ship.Portal.Broker;

/// <summary>
/// The one alert the broker can't send: that it's gone. While it's connected the portal keeps a copy of the webhook and its
/// secret (encrypted, <c>offline-alerts.bin</c>); after <see cref="Grace"/> without it, the webhook is told once, and again
/// when it's back. A broker that keeps dropping and reconnecting is told of too. Unpairing forgets the copy.
/// </summary>
internal sealed partial class OfflineAlerts : BackgroundService
{
    public static readonly TimeSpan Grace = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    /// <summary>This many disconnects within <see cref="UnstableWindow"/> is a broker that keeps dropping.</summary>
    public const int UnstableDrops = 3;

    public static readonly TimeSpan UnstableWindow = TimeSpan.FromMinutes(15);

    private readonly BrokerHub _hub;
    private readonly BrokerTrustStore? _trust;
    private readonly Lock _gate = new();
    private readonly Queue<DateTimeOffset> _drops = new();
    private bool _wasConnected;
    private DateTimeOffset _lastUnstable = DateTimeOffset.MinValue;
    private readonly IDataProtector _protector;
    private readonly TimeProvider _time;
    private readonly PushHttp _http;
    private readonly ILogger<OfflineAlerts> _logger;
    private readonly string _path;
    private DateTimeOffset? _goneSince;
    private bool _told;

    public OfflineAlerts(
        string dataPath, BrokerHub hub, IDataProtectionProvider protection, TimeProvider time, ILogger<OfflineAlerts> logger,
        BrokerTrustStore? trust = null, PushHttp? http = null)
    {
        _hub = hub;
        _trust = trust;
        _wasConnected = hub.Status.IsConnected;
        hub.StatusChanged += OnStatusChanged;
        _protector = protection.CreateProtector("Ship.Portal.OfflineAlerts.v1");
        _time = time;
        _logger = logger;
        _http = http ?? new PushHttp();
        _path = Path.Combine(dataPath, "offline-alerts.bin");
    }

    public override void Dispose()
    {
        _hub.StatusChanged -= OnStatusChanged;
        base.Dispose();
    }

    // Counted as they happen: a broker that drops and is back within a minute looks fine to each check.
    private void OnStatusChanged()
    {
        lock (_gate)
        {
            var connected = _hub.Status.IsConnected;
            if (_wasConnected && !connected)
            {
                _drops.Enqueue(_time.GetUtcNow());
                if (_drops.Count > UnstableDrops)
                {
                    _drops.Dequeue();
                }
            }

            _wasConnected = connected;
        }
    }

    private bool IsUnstable(DateTimeOffset now)
    {
        lock (_gate)
        {
            return _drops.Count >= UnstableDrops && now - _drops.Peek() <= UnstableWindow;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await CheckAsync(stoppingToken);
            }
#pragma warning disable CA1031 // Alerting must never stop the portal.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                LogFailed(_logger, ex);
            }

            await Task.Delay(Interval, _time, stoppingToken);
        }
    }

    internal async Task CheckAsync(CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();
        // Unpaired on purpose (from Settings, or by removing broker.json): nothing to be offline from.
        if (_trust is { Current: null } && !_hub.Status.IsConnected)
        {
            File.Delete(_path);
            _goneSince = null;
            _told = false;
            lock (_gate)
            {
                _drops.Clear();
            }

            return;
        }

        if (IsUnstable(now) && now - _lastUnstable >= TimeSpan.FromHours(1) &&
            await TellAsync("brokerUnstable", "Broker keeps disconnecting",
                $"The broker has dropped its connection to the SHIP portal {UnstableDrops} times in {(int)UnstableWindow.TotalMinutes} minutes.", cancellationToken))
        {
            _lastUnstable = now;
        }

        if (_hub.Status.IsConnected)
        {
            var response = await _hub.SendAsync(AdminAlertOperations.Offline, null, cancellationToken);
            if (response.Success && response.PayloadAs<OfflineAlertSettings>() is { } latest)
            {
                Keep(latest);
            }

            _goneSince = null;
            if (_told && await TellAsync("brokerOnline", "Broker back online", "The SHIP portal can reach the broker again.", cancellationToken))
            {
                _told = false;
            }

            return;
        }

        _goneSince ??= now;
        if (!_told && now - _goneSince >= Grace)
        {
            _told = await TellAsync("brokerOffline", "Broker offline",
                $"The SHIP portal hasn't reached the broker since {_goneSince:u}. Passwords can't be changed or reset until it's back.", cancellationToken);
        }
    }

    private void Keep(OfflineAlertSettings settings)
    {
        if (settings.Url is null)
        {
            File.Delete(_path);
            return;
        }

        if (Load() != settings)
        {
            File.WriteAllBytes(_path + ".tmp", _protector.Protect(JsonSerializer.SerializeToUtf8Bytes(settings)));
            File.Move(_path + ".tmp", _path, overwrite: true);
        }
    }

    private OfflineAlertSettings? Load()
    {
        try
        {
            return File.Exists(_path) ? JsonSerializer.Deserialize<OfflineAlertSettings>(_protector.Unprotect(File.ReadAllBytes(_path))) : null;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or IOException)
        {
            LogFailed(_logger, ex);
            return null;
        }
    }

    private async Task<bool> TellAsync(string kind, string title, string message, CancellationToken cancellationToken)
    {
        if (Load() is not { Url: { } url, Secret: { } secret } settings)
        {
            return false;
        }

        var problem = await AlertWebhook.SendAsync(_http, url, secret, settings.AllowPrivateNetwork, kind, title, message, _time.GetUtcNow(), cancellationToken);
        if (problem is null)
        {
            LogSent(_logger, title);
            return true;
        }

        LogNotSent(_logger, title, problem);
        return false;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Sent the admin alert '{Title}' to the webhook.")]
    private static partial void LogSent(ILogger logger, string title);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The admin alert '{Title}' didn't reach the webhook: {Reason}")]
    private static partial void LogNotSent(ILogger logger, string title, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Checking for the broker offline alert failed.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
