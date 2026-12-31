using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.PushChannels;

namespace Ship.Broker.Core.Notifications;

/// <summary>A locked out account, as <see cref="INotificationDirectory.FindLockedOutAsync"/> finds it.</summary>
public sealed record LockedAccount(string Sid, string SamAccountName, DateTimeOffset LockedAt);

/// <summary>A member of a group, as <see cref="INotificationDirectory.FindGroupMembersAsync"/> finds them.</summary>
public sealed record GroupMember(string Sid, string SamAccountName);

/// <summary>
/// Tells people their account was locked (<see cref="NotificationsPolicy.AccountLocked"/>). The directory is asked for new
/// lockouts every time <see cref="NotificationWorker"/> checks its schedule, so a lockout from any sign-in counts, not only one
/// through SHIP. Lockouts from before the broker started aren't told, and one account is told at most once an hour.
/// </summary>
public sealed partial class LockoutNotices(
    INotificationDirectory directory,
    SecurityNotices notices,
    IOptionsMonitor<NotificationsPolicy> policy,
    IBrokerMailer mailer,
    PushNotices push,
    TimeProvider timeProvider,
    ILogger<LockoutNotices> logger)
{
    /// <summary>The most lockouts read at once.</summary>
    public const int MaxRead = 5000;

    /// <summary>The most notices one check queues; the rest are queued by the following checks, so a password spray doesn't overflow the outbox.</summary>
    public const int MaxPerCheck = 200;

    /// <summary>How far back each check looks again, for lockouts another domain controller recorded and replicated late.</summary>
    public static readonly TimeSpan Overlap = TimeSpan.FromMinutes(10);

    /// <summary>How long after telling someone they aren't told about another lockout.</summary>
    public static readonly TimeSpan Quiet = TimeSpan.FromHours(1);

    private readonly DateTimeOffset _started = timeProvider.GetUtcNow();
    private readonly Dictionary<string, DateTimeOffset> _told = new(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset? _checked;

    public async Task CheckAsync(CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        if (policy.CurrentOrNull() is not { AccountLocked: true } || !(mailer.IsConfigured || push.On))
        {
            // Turned on later, it tells about new lockouts, not the ones from while it was off.
            _checked = now;
            return;
        }

        var since = (_checked ?? _started) - Overlap;
        var locked = await directory.FindLockedOutAsync(since < _started ? _started : since, MaxRead, cancellationToken);
        _checked = now;

        foreach (var (sid, _) in _told.Where(entry => now - entry.Value >= Quiet).ToList())
        {
            _told.Remove(sid);
        }

        // Those not queued now are found again: the next check looks back over the overlap.
        foreach (var account in locked.DistinctBy(account => account.Sid, StringComparer.OrdinalIgnoreCase).Where(account => !_told.ContainsKey(account.Sid)).Take(MaxPerCheck).ToList())
        {
            _told[account.Sid] = now;
            LogLocked(logger, account.SamAccountName);
            notices.Locked(account);
        }
    }

    [LoggerMessage(EventId = 6207, Level = LogLevel.Information, Message = "{Account} is locked out; a security notice was queued.")]
    private static partial void LogLocked(ILogger logger, string account);
}
