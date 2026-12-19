using System.Net.NetworkInformation;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Observability;

/// <summary>
/// Sends audit events to the syslog server in <see cref="AuditForwardingPolicy"/>, in the background and in order. Events wait
/// in a bounded queue while the server can't be reached; when it's full the oldest are dropped and counted (event 8302 says
/// how many, at most once a minute). Logging never waits for the network: <see cref="Enqueue"/> only adds to the queue.
/// </summary>
public sealed partial class AuditForwarder(
    IOptionsMonitor<AuditForwardingPolicy> policy, ISyslogTransportFactory transports, TimeProvider time, ILogger<AuditForwarder> logger)
{
    /// <summary>The ID a "Send test event" message carries in syslog (it isn't written to the event log).</summary>
    public const int TestEventId = 8306;

    /// <summary>Dropped events are reported at most this often.</summary>
    public static readonly TimeSpan ReportEvery = TimeSpan.FromMinutes(1);

    /// <summary>While the server can't be reached, the same problem is reported again at most this often.</summary>
    public static readonly TimeSpan RepeatFailureEvery = TimeSpan.FromMinutes(10);

    public static readonly TimeSpan FirstRetryDelay = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan MaxRetryDelay = TimeSpan.FromMinutes(1);

    private readonly Lock _gate = new();
    private readonly Queue<AuditEvent> _queue = new();
    private readonly Channel<bool> _wake = System.Threading.Channels.Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });
    private long _forwarded;
    private long _dropped;
    private long _droppedReported;
    private DateTimeOffset _lastDropReport = DateTimeOffset.MinValue;

    // How many events ever left the head of the queue (sent, dropped or cleared), so an event's position is _removed when it's
    // the head. _sending is the position of the event being sent (-1: none), and _sendingEvicted says a newer event pushed it
    // out meanwhile: it no longer counts toward the queue, and it's counted as dropped only if it doesn't go out after all.
    private long _removed;
    private long _sending = -1;
    private bool _sendingEvicted;

    /// <summary>Events sent since the broker started.</summary>
    public long Forwarded => Interlocked.Read(ref _forwarded);

    /// <summary>Events dropped because the queue was full, since the broker started.</summary>
    public long Dropped
    {
        get
        {
            lock (_gate)
            {
                return _dropped;
            }
        }
    }

    /// <summary>Events waiting to be sent, including the one being sent or retried.</summary>
    public int Queued
    {
        get
        {
            lock (_gate)
            {
                return _queue.Count;
            }
        }
    }

    /// <summary>The section as it applies now, or null when it can't be used (then nothing is forwarded).</summary>
    public AuditForwardingPolicy? Policy => policy.CurrentOrNull();

    /// <summary>Whether an event with this ID and level would be forwarded now (checked before an event's message is even written).</summary>
    public bool Wants(int eventId, AuditSeverity severity) => Policy?.Accepts(eventId, severity) == true;

    /// <summary>Queues an event if the settings forward it, dropping the oldest when the queue is full. Never blocks or throws for the network.</summary>
    public void Enqueue(AuditEvent audit)
    {
        ArgumentNullException.ThrowIfNull(audit);
        if (Policy is not { } current || !current.Accepts(audit.EventId, audit.Severity))
        {
            return;
        }

        lock (_gate)
        {
            // The event being sent or retried stays at the head until it went out, so it's pushed out like any other and the
            // bound holds.
            while (_queue.Count >= current.QueueSize)
            {
                _queue.Dequeue();
                if (_removed == _sending)
                {
                    _sendingEvicted = true;
                }
                else
                {
                    _dropped++;
                }

                _removed++;
            }

            _queue.Enqueue(audit);
        }

        _wake.Writer.TryWrite(true);
    }

    /// <summary>Sends queued events until <paramref name="cancellationToken"/> is cancelled (the host runs it in the background).</summary>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        ISyslogTransport? transport = null;
        SyslogTarget? connectedTo = null;
        SyslogTarget? announced = null;
        var delay = FirstRetryDelay;
        var failing = false;
        var lastFailureReport = DateTimeOffset.MinValue;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                ReportDrops();
                var current = Policy;
                if (current is not { IsOn: true })
                {
                    // Turned off (or the section can't be used): what was waiting isn't sent later to a server chosen since.
                    lock (_gate)
                    {
                        _removed += _queue.Count;
                        _queue.Clear();
                    }

                    transport?.Dispose();
                    (transport, connectedTo, announced, failing, delay) = (null, null, null, false, FirstRetryDelay);
                    await WaitForWorkAsync(cancellationToken);
                    continue;
                }

                if (Queued == 0)
                {
                    await WaitForWorkAsync(cancellationToken);
                    continue;
                }

                var target = current.Target;
                try
                {
                    if (transport is null || connectedTo != target)
                    {
                        transport?.Dispose();
                        transport = null;
                        transport = await transports.ConnectAsync(target, cancellationToken);
                        connectedTo = target;
                        if (announced != target)
                        {
                            announced = target;
                            LogForwarding(logger, target);
                        }
                    }

                    // Only this loop takes events off the queue, so it still has one. The oldest is chosen once connected, so one
                    // pushed out while connecting is never sent.
                    var pending = StartSending();
                    var sent = false;
                    try
                    {
                        await transport.SendAsync(SyslogFormatter.Format(pending, current.Facility, HostName, Environment.ProcessId), cancellationToken);
                        sent = true;
                    }
                    finally
                    {
                        FinishSending(sent);
                    }

                    Interlocked.Increment(ref _forwarded);
                    if (failing)
                    {
                        failing = false;
                        delay = FirstRetryDelay;
                        LogReachedAgain(logger, target, Queued);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    transport?.Dispose();
                    (transport, connectedTo) = (null, null);
                    var now = time.GetUtcNow();
                    if (!failing || now - lastFailureReport >= RepeatFailureEvery)
                    {
                        lastFailureReport = now;
                        LogUnreachable(logger, target, ex is SyslogSendException ? ex.Message : $"an unexpected {ex.GetType().Name}", current.QueueSize);
                    }

                    failing = true;
                    await Task.Delay(delay, time, cancellationToken);
                    delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, MaxRetryDelay.Ticks));
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The broker is stopping.
        }
        finally
        {
            transport?.Dispose();
        }
    }

    /// <summary>
    /// "Send test event": one message to <paramref name="target"/> on a connection of its own, never through the queue, so it
    /// shows whether the settings work without sending anything real.
    /// </summary>
    /// <exception cref="SyslogSendException">It didn't go out.</exception>
    public async Task SendTestAsync(SyslogTarget target, SyslogFacility facility, AuditEvent test, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(test);
        using var transport = await transports.ConnectAsync(target, cancellationToken);
        await transport.SendAsync(SyslogFormatter.Format(test, facility, HostName, Environment.ProcessId), cancellationToken);
    }

    /// <summary>This machine's name for syslog's HOSTNAME: its full DNS name when it has one.</summary>
    internal static string HostName => field ??= FullName();

    private static string FullName()
    {
        var name = Environment.MachineName;
        try
        {
            var domain = IPGlobalProperties.GetIPGlobalProperties().DomainName;
            return string.IsNullOrWhiteSpace(domain) || name.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase) ? name : $"{name}.{domain}";
        }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException)
        {
            return name;
        }
    }

    // The oldest event, left in the queue (and counting toward its size) until it went out.
    private AuditEvent StartSending()
    {
        lock (_gate)
        {
            var next = _queue.Peek();
            (_sending, _sendingEvicted) = (_removed, false);
            return next;
        }
    }

    // A sent event leaves the queue, unless a newer one pushed it out already; one that was pushed out and didn't go out is
    // dropped.
    private void FinishSending(bool sent)
    {
        lock (_gate)
        {
            if (_sendingEvicted)
            {
                if (!sent)
                {
                    _dropped++;
                }
            }
            else if (sent)
            {
                _queue.Dequeue();
                _removed++;
            }

            (_sending, _sendingEvicted) = (-1, false);
        }
    }

    // Waits for an event to be queued, or until it's time to say how many were dropped.
    private async Task WaitForWorkAsync(CancellationToken cancellationToken)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var woken = _wake.Reader.WaitToReadAsync(wait.Token).AsTask();
        var timer = Task.Delay(ReportEvery, time, wait.Token);
        await Task.WhenAny(woken, timer);
        await wait.CancelAsync();
        cancellationToken.ThrowIfCancellationRequested();
        _wake.Reader.TryRead(out _);
    }

    private void ReportDrops()
    {
        long dropped;
        lock (_gate)
        {
            dropped = _dropped;
        }

        var now = time.GetUtcNow();
        if (dropped > _droppedReported && now - _lastDropReport >= ReportEvery)
        {
            LogDropped(logger, dropped - _droppedReported, dropped);
            _droppedReported = dropped;
            _lastDropReport = now;
        }
    }

    [LoggerMessage(EventId = 8300, Level = LogLevel.Information, Message = "Audit forwarding sends events to {Server}.")]
    private static partial void LogForwarding(ILogger logger, SyslogTarget server);

    [LoggerMessage(EventId = 8301, Level = LogLevel.Warning,
        Message = "Audit forwarding couldn't send to {Server}: {Reason}. Events wait in the queue (at most {QueueSize}) and go out once the server answers again.")]
    private static partial void LogUnreachable(ILogger logger, SyslogTarget server, string reason, int queueSize);

    [LoggerMessage(EventId = 8302, Level = LogLevel.Warning,
        Message = "Audit forwarding dropped {Count} events because its queue was full while the syslog server couldn't keep up or wasn't reachable ({Total} since the broker started).")]
    private static partial void LogDropped(ILogger logger, long count, long total);

    [LoggerMessage(EventId = 8303, Level = LogLevel.Information, Message = "Audit forwarding reached {Server} again; {Waiting} queued events are on their way.")]
    private static partial void LogReachedAgain(ILogger logger, SyslogTarget server, int waiting);
}
