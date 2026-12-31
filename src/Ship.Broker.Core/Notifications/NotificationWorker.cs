using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Alerts;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// The background work behind notifications, run by the host for as long as it runs (the broker service on a DC, the portal
/// in direct LDAP mode): sends queued security notices, and runs password expiry reminders when they're due or an admin
/// asked for them. Stops when <see cref="RunAsync"/>'s token is cancelled.
/// </summary>
public sealed partial class NotificationWorker(
    NotificationOutbox queue, SecurityNoticeSender sender, ExpiryReminders reminders, LockoutNotices lockouts, AdminAlerts alerts, TimeProvider timeProvider,
    ILogger<NotificationWorker> logger)
{
    /// <summary>Notices sent at once, so one waiting to be retried doesn't hold up the rest.</summary>
    public const int Senders = 2;

    /// <summary>The audit scope's operation for sending one security notice.</summary>
    public const string NoticeOperation = "notifications.securityNotice";

    /// <summary>How often the schedule is checked.</summary>
    public static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(1);

    private readonly Channel<bool> _runNow = System.Threading.Channels.Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });
    private int _active;

    /// <summary>Whether a host is running it (without one, nothing is sent).</summary>
    public bool IsRunning => Volatile.Read(ref _active) > 0;

    /// <summary>Asks for a run of reminders as soon as possible; false when no host is running the worker.</summary>
    public bool RequestReminders() => IsRunning && _runNow.Writer.TryWrite(true);

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        Interlocked.Increment(ref _active);
        try
        {
            await Task.WhenAll([.. Enumerable.Range(0, Senders).Select(_ => SendNoticesAsync(stoppingToken)), ScheduleAsync(stoppingToken)]);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Stopping.
        }
        finally
        {
            Interlocked.Decrement(ref _active);
        }
    }

    private async Task SendNoticesAsync(CancellationToken stoppingToken)
    {
        while (await queue.Reader.WaitToReadAsync(stoppingToken))
        {
            while (queue.Reader.TryRead(out var notice))
            {
                try
                {
                    await SendAsync(notice, stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    LogFailed(logger, ex, "sending a security notice");
                }
            }
        }
    }

    /// <summary>
    /// Sends one notice in an audit scope of its own, naming who made the change and the account it's about, so the events about
    /// it show up with the request that caused it and on the account's SHIP activity.
    /// </summary>
    private async Task SendAsync(SecurityNotice notice, CancellationToken stoppingToken)
    {
        using var scope = AuditScope.Begin(logger, NoticeOperation);
        if (notice.Actor is { } actor)
        {
            AuditScope.SetActor(actor.Name, actor.Sid);
        }

        AuditScope.AddTarget(null, notice.Sid);
        await sender.SendAsync(notice, stoppingToken);
    }

    private async Task ScheduleAsync(CancellationToken stoppingToken)
    {
        while (true)
        {
            try
            {
                await lockouts.CheckAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogFailed(logger, ex, "checking for locked out accounts");
            }

            try
            {
                await alerts.CheckAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogFailed(logger, ex, "checking for admin alerts");
            }

            try
            {
                if (_runNow.Reader.TryRead(out _))
                {
                    await reminders.RunAsync(ReminderTrigger.Settings, stoppingToken);
                }
                else if (reminders.IsDue(timeProvider.GetUtcNow()))
                {
                    await reminders.RunAsync(ReminderTrigger.Schedule, stoppingToken);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogFailed(logger, ex, "checking whether password expiry reminders are due");
            }

            using var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            var tick = Task.Delay(CheckInterval, timeProvider, wait.Token);
            var asked = _runNow.Reader.WaitToReadAsync(wait.Token).AsTask();
            await Task.WhenAny(tick, asked);
            await wait.CancelAsync();
            stoppingToken.ThrowIfCancellationRequested();
        }
    }

    [LoggerMessage(EventId = 6206, Level = LogLevel.Error, Message = "Notifications: {What} failed.")]
    private static partial void LogFailed(ILogger logger, Exception exception, string what);
}
