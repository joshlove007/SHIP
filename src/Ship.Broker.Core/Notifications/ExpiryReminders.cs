using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Recovery;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// Password expiry reminders: once a day (<see cref="NotificationWorker"/>), or when an admin asks in Settings, reads the
/// users in <see cref="NotificationsPolicy.ReminderOus"/> whose password expires within the largest of
/// <see cref="NotificationsPolicy.ReminderDays"/>, and emails each a reminder at most once per number of days per password
/// (<see cref="ReminderState"/>). Accounts that are disabled, built in, need a smart card, or whose password never expires
/// or must be changed anyway are skipped; so is everyone when a group the policy names can't be found, rather than sending
/// to people outside it. At most <see cref="NotificationsPolicy.MaxRemindersPerRun"/> go out per run, soonest expiry first,
/// at <see cref="NotificationsPolicy.RemindersPerMinute"/>; each is tried a few times, and a run stops when mail keeps failing.
/// </summary>
public sealed partial class ExpiryReminders(
    INotificationDirectory directory,
    IOptionsMonitor<NotificationsPolicy> policy,
    IReminderStateStore store,
    IBrokerMailer mailer,
    TimeProvider timeProvider,
    ILogger<ExpiryReminders> logger)
{
    /// <summary>The most directory entries one run reads.</summary>
    public const int MaxScanned = 50_000;

    /// <summary>The audit scope's operation for a run outside a request (the daily one, or one an admin asked for in Settings).</summary>
    public const string RunOperation = "notifications.reminders";

    /// <summary>How many people a preview lists by name.</summary>
    public const int PreviewLines = 50;

    private const int SaveEvery = 25;
    private const int MaxFailuresInARow = 3;

    /// <summary>How long to wait before each try after the first, per reminder.</summary>
    public static IReadOnlyList<TimeSpan> RetryDelays { get; } = [TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(2)];

    private readonly Lock _gate = new();
    private int _running;
    private bool _lastScheduledKnown;
    private DateOnly? _lastScheduled;

    /// <summary>Whether a run is going on now.</summary>
    public bool IsRunning => Volatile.Read(ref _running) == 1;

    /// <summary>
    /// Whether the daily run is due: reminders are on, it's past the time of day (the host's time zone) and there was no
    /// scheduled run today. A host that was down at that time catches up when it starts.
    /// </summary>
    public bool IsDue(DateTimeOffset now)
    {
        if (policy.CurrentOrNull() is not { RemindersEnabled: true, SendTime: { } at })
        {
            return false;
        }

        var local = TimeZoneInfo.ConvertTime(now, timeProvider.LocalTimeZone).DateTime;
        return TimeOnly.FromDateTime(local) >= at && LastScheduled() != DateOnly.FromDateTime(local);
    }

    /// <summary>Who would get a reminder now, without sending anything.</summary>
    public async Task<ReminderPreview> PreviewAsync(CancellationToken cancellationToken)
    {
        if (policy.CurrentOrNull() is not { } current)
        {
            return ReminderPreview.Refused("The Notifications settings can't be used. Fix them first.");
        }

        var now = timeProvider.GetUtcNow();
        ReminderState state;
        try
        {
            state = ReminderState.Parse(store.Read());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            LogStateUnreadable(logger, ex, ex.Message);
            return ReminderPreview.Refused("The record of reminders already sent can't be read. The broker's event log has the details.");
        }

        var (plan, refusal) = await PlanAsync(current, state, now, cancellationToken);
        if (plan is null)
        {
            return ReminderPreview.Refused(refusal!);
        }

        var lines = plan.Due.Take(PreviewLines).Select(reminder =>
            $"{reminder.Candidate.Account.DisplayName} ({reminder.Candidate.Account.SamAccountName}): expires {WhenText(reminder.Days)}, on {Date(reminder.Expires)}, to {string.Join(" and ", reminder.Addresses.Select(ContactMail.Mask))}");
        return new ReminderPreview(null, plan, [.. lines]);
    }

    /// <summary>Sends the reminders that are due. Null when the run was refused or failed (both logged), or another run is going.</summary>
    public async Task<ReminderSummary?> RunAsync(ReminderTrigger trigger, CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _running, 1) == 1)
        {
            LogRefused(logger, trigger, "a run is already going");
            return null;
        }

        try
        {
            // Run by the worker, outside any request: the run gets an audit scope of its own, and each reminder names its account.
            using var scope = Operations.AuditScope.Current is null ? Operations.AuditScope.Begin(logger, RunOperation) : null;
            return await RunOnceAsync(trigger, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogRunFailed(logger, ex, trigger);
            return null;
        }
        finally
        {
            Volatile.Write(ref _running, 0);
        }
    }

    private async Task<ReminderSummary?> RunOnceAsync(ReminderTrigger trigger, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var today = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(now, timeProvider.LocalTimeZone).DateTime);
        if (trigger == ReminderTrigger.Schedule)
        {
            // Whatever happens next, the day's run happened: a failure is logged once, not every minute.
            lock (_gate)
            {
                _lastScheduled = today;
                _lastScheduledKnown = true;
            }
        }

        if (policy.CurrentOrNull() is not { } current)
        {
            LogRefused(logger, trigger, "the Notifications section of the policy can't be used");
            return null;
        }

        if (!current.RemindersEnabled)
        {
            LogRefused(logger, trigger, "reminders are turned off");
            return null;
        }

        if (!mailer.IsConfigured)
        {
            LogRefused(logger, trigger, "mail isn't set up");
            return null;
        }

        ReminderState state;
        try
        {
            state = ReminderState.Parse(store.Read());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            // Starting over would send everyone every reminder again, so nothing goes out until it's fixed (or removed).
            LogStateUnreadable(logger, ex, ex.Message);
            return null;
        }

        state.Prune(now);
        if (trigger == ReminderTrigger.Schedule)
        {
            state.LastRun = today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }

        var (plan, refusal) = await PlanAsync(current, state, now, cancellationToken);
        if (plan is null)
        {
            LogRefused(logger, trigger, refusal!);
            TrySave(state);
            return null;
        }

        if (plan.Truncated)
        {
            LogTruncated(logger, MaxScanned);
        }

        LogStarted(logger, trigger, plan.Due.Count);
        var interval = TimeSpan.FromMinutes(1) / current.RemindersPerMinute;
        var (sent, failed, failuresInARow, stoppedEarly) = (0, 0, 0, false);
        try
        {
            stoppedEarly = await SendAsync();
        }
        finally
        {
            // Also when the host stops in the middle: what went out must be on record, or it goes out again.
            TrySave(state);
        }

        var summary = new ReminderSummary(sent, failed, plan.Due.Count - sent - failed + plan.Deferred, plan.AlreadySent, plan.NoAddress, plan.Scanned, plan.Truncated, stoppedEarly);
        LogSummary(logger, trigger, summary.Sent, summary.Failed, summary.AlreadySent, summary.NoAddress, summary.Left, summary.Scanned);
        return summary;

        // True when the run stopped early (mail kept failing, or the record couldn't be saved).
        async Task<bool> SendAsync()
        {
            for (var i = 0; i < plan.Due.Count; i++)
            {
                if (i > 0)
                {
                    await Task.Delay(interval, timeProvider, cancellationToken);
                }

                var reminder = plan.Due[i];
                var account = reminder.Candidate.Account;
                using var focus = Operations.AuditScope.Focus([(null, account.Sid)]);
                Exception? failure = null;
                var recorded = false;
                foreach (var address in reminder.Addresses)
                {
                    var error = await SecurityNoticeSender.TrySendAsync(mailer, Mail(current, reminder, address, now), RetryDelays, timeProvider, cancellationToken);
                    failure ??= error;
                    if (error is null && !recorded)
                    {
                        // On record as soon as one address got it, before anything else can stop the run.
                        state.Record(account.Sid, reminder.Candidate.PasswordLastSet!.Value, reminder.Threshold, timeProvider.GetUtcNow());
                        recorded = true;
                    }
                }

                if (recorded)
                {
                    sent++;
                    failuresInARow = 0;
                    if (sent % SaveEvery == 0 && !TrySave(state))
                    {
                        return true;
                    }

                    continue;
                }

                failed++;
                LogReminderFailed(logger, failure!, account.SamAccountName, RetryDelays.Count + 1);
                if (++failuresInARow >= MaxFailuresInARow)
                {
                    LogStoppedEarly(logger, MaxFailuresInARow);
                    return true;
                }
            }

            return false;
        }
    }

    private async Task<(ReminderPlan? Plan, string? Refusal)> PlanAsync(NotificationsPolicy current, ReminderState state, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var ous = current.ReminderOus.Where(ou => !string.IsNullOrWhiteSpace(ou)).Select(ou => ou.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (ous.Count == 0)
        {
            return (null, "no OUs are set for reminders");
        }

        var thresholds = current.Thresholds;
        if (thresholds.Count == 0)
        {
            return (null, "no numbers of days are set for reminders");
        }

        var groupSids = new List<string>();
        foreach (var group in current.ReminderGroups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            // Without the group, "only members of these groups" can't be told apart from everyone, so nobody gets one.
            if (await directory.FindGroupSidAsync(group, cancellationToken) is not { } sid)
            {
                return (null, $"the group '{group}' wasn't found");
            }

            groupSids.Add(sid);
        }

        var horizon = now + TimeSpan.FromDays(thresholds[0]);
        var scan = await directory.FindPasswordExpiriesAsync(new ExpirySearch(ous, horizon, groupSids.Count > 0, MaxScanned), cancellationToken);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var due = new List<PlannedReminder>();
        var (alreadySent, noAddress) = (0, 0);
        foreach (var candidate in scan.Accounts)
        {
            if (candidate is null || !seen.Add(candidate.Account.Sid) || !IsEligible(candidate, ous, groupSids, now, horizon))
            {
                continue;
            }

            var expires = candidate.PasswordExpires!.Value;
            var days = Math.Max(1, (int)Math.Ceiling((expires - now).TotalDays));
            var threshold = thresholds.Where(limit => days <= limit).Min();
            if (state.WasSent(candidate.Account.Sid, candidate.PasswordLastSet!.Value, threshold))
            {
                alreadySent++;
                continue;
            }

            var addresses = NotificationAddresses.For(current.SendTo, candidate.RecoveryEmail, candidate.Mail);
            if (addresses.Count == 0)
            {
                noAddress++;
                continue;
            }

            due.Add(new PlannedReminder(candidate, expires, days, threshold, addresses));
        }

        // The limit applies to the people who are actually due, soonest expiry first; the rest wait for the next run.
        var ordered = due.OrderBy(reminder => reminder.Expires).ThenBy(reminder => reminder.Candidate.Account.SamAccountName, StringComparer.OrdinalIgnoreCase).ToList();
        var taken = ordered.Take(current.MaxRemindersPerRun).ToList();
        return (new ReminderPlan(taken, ordered.Count - taken.Count, alreadySent, noAddress, scan.Scanned, scan.Truncated), null);
    }

    /// <summary>Whether a reminder may go to <paramref name="candidate"/> at all. Anything unknown counts against it.</summary>
    internal static bool IsEligible(ExpiryCandidate candidate, IReadOnlyList<string> ous, IReadOnlyList<string> groupSids, DateTimeOffset now, DateTimeOffset horizon)
    {
        var account = candidate.Account;
        return AccountPolicy.CanSignIn(account) &&
               ous.Count > 0 && RecoveryEligibility.IsInAllowedOus(account.DistinguishedName, ous) &&
               !candidate.NeverExpires && !candidate.MustChange && !candidate.SmartcardRequired &&
               candidate.PasswordLastSet is not null &&
               candidate.PasswordExpires is { } expires && expires > now && expires <= horizon &&
               (groupSids.Count == 0 || (candidate.GroupSids is { } memberOf && memberOf.Any(sid => groupSids.Contains(sid, StringComparer.OrdinalIgnoreCase))));
    }

    /// <summary>The reminder for one person at one address, from the policy's templates.</summary>
    internal static BrokerMail Mail(NotificationsPolicy current, PlannedReminder reminder, string address, DateTimeOffset now)
    {
        var account = reminder.Candidate.Account;
        var portal = current.Portal;
        var change = portal is null ? string.Empty : new Uri(portal, "password").ToString();
        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [ReminderTemplate.Name] = OneLine(account.DisplayName),
            [ReminderTemplate.Account] = OneLine(account.SamAccountName),
            [ReminderTemplate.Days] = reminder.Days.ToString(CultureInfo.InvariantCulture),
            [ReminderTemplate.When] = WhenText(reminder.Days),
            [ReminderTemplate.ExpiresOn] = Date(reminder.Expires),
            [ReminderTemplate.ChangePasswordUrl] = change,
            [ReminderTemplate.PortalUrl] = portal?.ToString() ?? string.Empty,
        };
        var text = ReminderTemplate.Text(current.ReminderText, values);
        var html = string.IsNullOrWhiteSpace(current.ReminderHtml)
            ? ReminderTemplate.HtmlFromText(text, [change, values[ReminderTemplate.PortalUrl]])
            : ReminderTemplate.Html(current.ReminderHtml, values);
        return new BrokerMail(address, OneLine(ReminderTemplate.Text(current.ReminderSubject, values)), text, html);
    }

    private static string WhenText(int days) => days <= 1 ? "within a day" : $"in {days} days";

    private static string Date(DateTimeOffset when) => when.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

    private static string OneLine(string text) => new([.. text.Select(c => char.IsControl(c) ? ' ' : c)]);

    private DateOnly? LastScheduled()
    {
        lock (_gate)
        {
            if (_lastScheduledKnown)
            {
                return _lastScheduled;
            }
        }

        DateOnly? last;
        try
        {
            last = ReminderState.Parse(store.Read()).LastRunDate;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            // The run itself reports it (and sends nothing).
            last = null;
        }

        lock (_gate)
        {
            if (!_lastScheduledKnown)
            {
                _lastScheduled = last;
                _lastScheduledKnown = true;
            }

            return _lastScheduled;
        }
    }

    private bool TrySave(ReminderState state)
    {
        try
        {
            store.Write(state.ToJson());
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogStateNotSaved(logger, ex, ex.Message);
            return false;
        }
    }

    [LoggerMessage(EventId = 6210, Level = LogLevel.Information, Message = "Password expiry reminders ({Trigger}): {Count} to send.")]
    private static partial void LogStarted(ILogger logger, ReminderTrigger trigger, int count);

    [LoggerMessage(EventId = 6211, Level = LogLevel.Information, Message = "Password expiry reminders ({Trigger}) finished: {Sent} sent, {Failed} failed, {AlreadySent} already reminded, {NoAddress} without an address to send to, {Left} left for the next run, out of {Scanned} accounts read.")]
    private static partial void LogSummary(ILogger logger, ReminderTrigger trigger, int sent, int failed, int alreadySent, int noAddress, int left, int scanned);

    [LoggerMessage(EventId = 6212, Level = LogLevel.Warning, Message = "Password expiry reminders ({Trigger}) refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, ReminderTrigger trigger, string reason);

    [LoggerMessage(EventId = 6213, Level = LogLevel.Error, Message = "The record of password expiry reminders already sent can't be read, so none are sent until it's fixed or removed: {Reason}")]
    private static partial void LogStateUnreadable(ILogger logger, Exception exception, string reason);

    [LoggerMessage(EventId = 6214, Level = LogLevel.Error, Message = "Sending a password expiry reminder to {Account} failed {Attempts} times; it's tried again on the next run.")]
    private static partial void LogReminderFailed(ILogger logger, Exception exception, string account, int attempts);

    [LoggerMessage(EventId = 6215, Level = LogLevel.Warning, Message = "Password expiry reminders read the first {Max} accounts and stopped; narrow ReminderOus so every account is read.")]
    private static partial void LogTruncated(ILogger logger, int max);

    [LoggerMessage(EventId = 6216, Level = LogLevel.Error, Message = "Password expiry reminders ({Trigger}) failed.")]
    private static partial void LogRunFailed(ILogger logger, Exception exception, ReminderTrigger trigger);

    [LoggerMessage(EventId = 6218, Level = LogLevel.Error, Message = "Password expiry reminders stopped after {Count} failed in a row; the rest are tried on the next run.")]
    private static partial void LogStoppedEarly(ILogger logger, int count);

    [LoggerMessage(EventId = 6219, Level = LogLevel.Error, Message = "The record of password expiry reminders couldn't be saved, so the run stopped (to avoid sending reminders twice): {Reason}")]
    private static partial void LogStateNotSaved(ILogger logger, Exception exception, string reason);
}
