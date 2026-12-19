using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.People;
using Ship.Channel;
using Ship.Core.Directory;
using Ship.Core.Mail;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// Scheduled stale account cleanup (<see cref="CleanupPolicy"/>): every <see cref="CleanupPolicy.EveryDays"/> days at
/// <see cref="CleanupPolicy.RunTime"/> (or when an admin presses Run now in Settings) it finds the stale accounts with the
/// broker's own rights, writes a report, and emails <see cref="CleanupPolicy.ReportTo"/> a link to it.
/// <para>
/// By default that's all it does. In <see cref="AdminCleanupMode.Disable"/> or <see cref="AdminCleanupMode.Move"/> mode it
/// also changes accounts, and only within narrow limits SHIP enforces itself, since nobody is signed in to act as: accounts
/// in <see cref="CleanupPolicy.Ous"/> only; never protected (adminCount=1), critical or built-in accounts, the admin group's
/// members (nested and primary group too) or anything excluded; only after every DC confirmed the account isn't used (or its
/// expiry passed); only after warning a user <see cref="CleanupPolicy.WarnDays"/> days earlier; at most
/// <see cref="CleanupPolicy.MaxChangesPerRun"/> a run; each object read and checked again right before the change, under the
/// <see cref="DirectoryWriteLock"/> every SHIP change takes, and the
/// disabled flag set with an exact swap. It never deletes. Anything it can't establish for sure (a group that can't be
/// found, state it can't read) stops the run.
/// </para>
/// </summary>
public sealed partial class CleanupRuns(
    ICleanupDirectory directory,
    IAdminObjectDirectory objects,
    ExactSignIns exact,
    ICleanupStore store,
    IBrokerMailer mailer,
    MailComposer composer,
    PortalAddress portal,
    IOptionsMonitor<CleanupPolicy> policy,
    IOptionsMonitor<AdminPolicy> adminPolicy,
    IOptionsMonitor<NotificationsPolicy> notifications,
    DirectoryWriteLock writes,
    TimeProvider timeProvider,
    ILogger<CleanupRuns> logger)
{
    /// <summary>The audit scope's operation for a run outside a request.</summary>
    public const string RunOperation = "cleanup.run";

    /// <summary>The most reads of other DCs one run makes for exact sign-ins.</summary>
    public const int ExactBudget = 2000;

    private const long AccountDisabled = 0x2;

    private const string BusyDetail = "SHIP was busy with another change to the directory; it waits for the next run.";

    private static readonly string[] Attributes = [.. StaleRules.Attributes, ProfileAttributes.RecoveryEmail, "mail"];

    private readonly Lock _gate = new();
    private int _running;
    private bool _lastScheduledKnown;
    private DateOnly? _lastScheduled;

    public bool IsRunning => Volatile.Read(ref _running) == 1;

    /// <summary>
    /// Whether a scheduled run is due: the schedule is on, it's past the time of day (the host's time zone), and the last
    /// scheduled run was at least <see cref="CleanupPolicy.EveryDays"/> days ago. A host that was down catches up when it starts.
    /// </summary>
    public bool IsDue(DateTimeOffset now)
    {
        if (policy.CurrentOrNull() is not { ScheduleEnabled: true, StartTime: { } at } current)
        {
            return false;
        }

        var local = TimeZoneInfo.ConvertTime(now, timeProvider.LocalTimeZone).DateTime;
        var today = DateOnly.FromDateTime(local);
        return TimeOnly.FromDateTime(local) >= at && (LastScheduled() is not { } last || today.DayNumber - last.DayNumber >= current.EveryDays);
    }

    /// <summary>The kept reports, newest first. Throws when the state can't be read.</summary>
    public IReadOnlyList<CleanupReport> Reports() => CleanupState.Parse(store.Read()).Reports;

    /// <summary>Runs once. Null when the run was refused or failed (both logged), or another run is going.</summary>
    public async Task<CleanupReport?> RunAsync(AdminCleanupTrigger trigger, CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _running, 1) == 1)
        {
            LogRefused(logger, trigger, "a run is already going");
            return null;
        }

        try
        {
            using var scope = AuditScope.Current is null ? AuditScope.Begin(logger, RunOperation) : null;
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

    private async Task<CleanupReport?> RunOnceAsync(AdminCleanupTrigger trigger, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var today = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(now, timeProvider.LocalTimeZone).DateTime);
        if (trigger == AdminCleanupTrigger.Schedule)
        {
            // Whatever happens next, this run happened: a refusal is logged once, not every minute.
            lock (_gate)
            {
                _lastScheduled = today;
                _lastScheduledKnown = true;
            }
        }

        if (policy.CurrentOrNull() is not { } current)
        {
            LogRefused(logger, trigger, "the Cleanup section of the policy can't be used");
            return null;
        }

        if (!current.ScheduleEnabled)
        {
            LogRefused(logger, trigger, "scheduled runs are turned off");
            return null;
        }

        if (!objects.IsAvailable)
        {
            LogRefused(logger, trigger, "it needs the broker on a domain controller (not direct LDAP mode)");
            return null;
        }

        CleanupState state;
        try
        {
            state = CleanupState.Parse(store.Read());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            // Starting over would forget who was warned when, so nothing runs until it's fixed (or removed).
            LogStateUnreadable(logger, ex, ex.Message);
            return null;
        }

        if (trigger == AdminCleanupTrigger.Schedule)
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

        var mode = current.ScheduledAction;
        LogStarted(logger, trigger, mode, plan.Scan.Stale.Count);
        var entries = new List<AdminCleanupEntry>();
        var (warned, changed, skipped, failed, left) = (0, 0, 0, 0, 0);
        var stillStale = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var saved = false;
        try
        {
            foreach (var candidate in plan.Scan.Stale)
            {
                stillStale.Add(candidate.Sid);

                var (outcome, detail) = current.Acts
                    ? await ActAsync(current, plan, state, candidate, warned + changed, now, cancellationToken)
                    : (AdminCleanupOutcome.Listed, null);
                switch (outcome)
                {
                    case AdminCleanupOutcome.Warned:
                        warned++;
                        break;
                    case AdminCleanupOutcome.Disabled or AdminCleanupOutcome.Moved:
                        changed++;
                        break;
                    case AdminCleanupOutcome.Skipped:
                        skipped++;
                        break;
                    case AdminCleanupOutcome.Failed:
                        failed++;
                        break;
                    case AdminCleanupOutcome.Left:
                        left++;
                        break;
                }

                if (entries.Count < CleanupState.MaxEntries)
                {
                    entries.Add(new AdminCleanupEntry(candidate.Item.Id, candidate.Item.Name, candidate.Item.Kind, candidate.Item.Location,
                        candidate.Reasons[0], candidate.LastSignIn, outcome, detail));
                }
            }

            // Warnings for accounts that aren't stale any more go (they signed in), so a later spell of disuse warns again. Only
            // when every candidate was read: a list cut short can't tell.
            if (!plan.Scan.Truncated)
            {
                foreach (var sid in state.Warned.Keys.Where(sid => !stillStale.Contains(sid)).ToList())
                {
                    state.Warned.Remove(sid);
                }
            }

            foreach (var (sid, warning) in state.Warned.ToList())
            {
                if (warning.At + CleanupState.KeepWarningsFor < now)
                {
                    state.Warned.Remove(sid);
                }
            }
        }
        finally
        {
            // Also when the host stops in the middle: who was warned (and what changed) must be on record.
            var summary = new AdminCleanupRunSummary(Guid.NewGuid(), now, trigger, mode, plan.Scan.Stale.Count, warned, changed, skipped, failed, left, plan.Scan.Truncated,
                // Whatever the report doesn't list: past the most it keeps, or not reached when the run stopped early.
                plan.Scan.Stale.Count - entries.Count);
            state.Add(new CleanupReport(summary, plan.Rules.Describe(), entries));
            saved = TrySave(state);
        }

        var report = state.Reports[0];
        LogFinished(logger, trigger, mode, report.Summary.Found, warned, changed, skipped, failed, left, plan.Scan.Excluded, report.Summary.Id);
        await EmailReportAsync(current, report, saved, cancellationToken);
        return report;
    }

    /// <summary>The rules and what the run found, or why it can't run.</summary>
    private async Task<(Plan? Plan, string? Refusal)> PlanAsync(CleanupPolicy current, CleanupState state, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var ous = current.ActOus;
        if (current.Acts && ous.Count == 0)
        {
            return (null, "no OUs to act in are set (Cleanup:Ous)");
        }

        var names = current.ExcludedGroups.ToList();
        if (current.Acts)
        {
            // Never the admins: without the admin group, they can't be told apart.
            if (adminPolicy.CurrentOrNull()?.Group is not { Length: > 0 } adminGroup || string.IsNullOrWhiteSpace(adminGroup))
            {
                return (null, "the admin group (Admin:Group) can't be read, so its members can't be left alone");
            }

            names.Add(adminGroup.Trim());
        }

        var (groups, missing) = await StaleScanner.ResolveGroupsAsync(names, (filter, max) => directory.SearchAsync([], filter, ["objectSid", "sAMAccountName"], max, cancellationToken));
        if (groups is null)
        {
            return (null, $"the group '{missing}' wasn't found (or more than one has that name)");
        }

        string? moveTo = null;
        var excludedOus = current.ExcludedOus.ToList();
        if (current.ScheduledAction == AdminCleanupMode.Move)
        {
            var value = current.MoveTo?.Trim() ?? string.Empty;
            var found = await directory.SearchAsync([], $"(&(objectCategory=organizationalUnit)(distinguishedName={LdapFilter.Escape(value)}))", ["objectGUID"], 2, cancellationToken);
            if (found.Entries is not [var destination] || AdminObjects.Id(destination) is null || !AdminDirectoryText.SameDn(destination.DistinguishedName, value))
            {
                return (null, $"the OU to move to ({value}) wasn't found");
            }

            moveTo = AdminObjectText.ParseLink(destination.DistinguishedName).DistinguishedName;
            // What's there already was moved before: it stays.
            excludedOus.Add(moveTo);
        }

        var rules = new StaleRules(now, current.InactiveDays, current.NeverSignedInDays, current.IncludeExpired, false, true, current.IncludeComputers, excludedOus, groups);
        var scan = await StaleScanner.ScanAsync(
            rules,
            filter => directory.SearchAsync(ous, filter, Attributes, current.MaxScanned, cancellationToken),
            exact,
            lastLogonRead: true,
            ExactBudget,
            // Changes need every DC's word, so at least the ones a run could change are asked about: what it would skip anyway
            // (outside its OUs, protected, or a user it can't warn) isn't, so it can't use up the questions and keep the rest waiting.
            current.Acts ? ordered => [.. ordered.Where(candidate => MayChange(current, ous, state, candidate, now)).Take(current.MaxChangesPerRun * 2)] : null,
            cancellationToken);
        return (new Plan(rules, scan, ous, moveTo, names), null);
    }

    /// <summary>What a run that changes accounts does with one: warn, wait, change, or leave it, and why.</summary>
    private async Task<(AdminCleanupOutcome Outcome, string? Detail)> ActAsync(
        CleanupPolicy current, Plan plan, CleanupState state, StaleCandidate candidate, int done, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var item = candidate.Item;
        using var focus = AuditScope.Focus([(item.Id, candidate.Sid)]);
        var label = $"{item.SamAccountName ?? item.Name} ({item.Id:D})";
        (AdminCleanupOutcome, string?) Skip(string why, string reason)
        {
            LogSkipped(logger, label, reason);
            return (AdminCleanupOutcome.Skipped, why);
        }

        if (done >= current.MaxChangesPerRun)
        {
            return (AdminCleanupOutcome.Left, "The most changes per run was reached; it waits for the next run.");
        }

        if (plan.WritesBusy)
        {
            return (AdminCleanupOutcome.Left, BusyDetail);
        }

        if (!InOus(plan.Ous, candidate.Entry))
        {
            return Skip("It isn't in the OUs scheduled runs act in.", "outside Cleanup:Ous");
        }

        if (item.IsProtected)
        {
            return Skip("It's a protected account (adminCount=1); scheduled runs never change those.", "protected account");
        }

        var signInBased = candidate.Reasons.Any(reason => reason != AdminStaleReason.Expired);
        if (signInBased && !candidate.Reasons.Contains(AdminStaleReason.Expired) && !candidate.Exact)
        {
            return Skip("Not every domain controller confirmed when it last signed in, so it was left alone.", "the last sign-in couldn't be confirmed on every domain controller");
        }

        var sid = candidate.Sid;
        // People are told first, unless their account already expired (they can't sign in to keep it anyway). A warning counts
        // only while nobody signed in since it was sent (and it isn't too old): otherwise they're warned again.
        CleanupWarning? warning = null;
        if (current.WarnDays > 0 && item.Kind == AdminObjectKind.User && signInBased)
        {
            if (!state.Warned.TryGetValue(sid, out warning) || !warning.Holds(item.Id, candidate.LastSignIn, now))
            {
                return await WarnAsync(current, state, candidate, label, now, cancellationToken);
            }

            var actsOn = warning.At.AddDays(current.WarnDays);
            if (now < actsOn)
            {
                return (AdminCleanupOutcome.WaitingForWarning, $"Warned on {Day(warning.At)}; it changes from {Day(actsOn)}.");
            }
        }

        // The final read and the change happen under the lock every SHIP change to the directory takes, so an admin's change
        // (a tree delete that checked what's inside, a group the account joins) can't land between them. When it's busy, the
        // account waits for the next run, and so do the rest (not warned either): the run doesn't wait again for each of them.
        using var held = await writes.TryEnterAsync(writes.Wait, cancellationToken);
        if (held is null)
        {
            plan.WritesBusy = true;
            LogSkipped(logger, label, "SHIP was busy with another change to the directory");
            return (AdminCleanupOutcome.Left, BusyDetail);
        }

        // Read and checked again right before the change, all of it: the cleanup filter itself (so a group the account joined
        // since the search, nested or primary, still excludes it), every DC's sign-in again, and the rules on what was read.
        var located = await directory.ReadAsync(item.Id, ["objectGUID"], cancellationToken);
        if (located is null)
        {
            return Skip("It doesn't exist anymore.", "it disappeared");
        }

        // The excluded groups (the admin group included) are resolved again too: a group nested into one since the search
        // brings its primary-group members, which memberOf doesn't show.
        var (groups, _) = await StaleScanner.ResolveGroupsAsync(plan.GroupNames, (filter, max) => directory.SearchAsync([], filter, ["objectSid", "sAMAccountName"], max, cancellationToken));
        if (groups is null)
        {
            return Skip("The groups it must never touch couldn't all be read again, so it was left alone.", "the excluded groups couldn't be resolved again");
        }

        var rules = plan.Rules with { ExcludedGroups = groups };
        var found = await directory.SearchAsync(plan.Ous, $"(&(distinguishedName={LdapFilter.Escape(PlainDn(located))}){rules.Filter()})", Attributes, 2, cancellationToken);
        var fresh = found.Entries.FirstOrDefault(entry => AdminObjects.Id(entry) == item.Id);
        var (verdict, again) = fresh is null ? (StaleVerdict.NotStale, null) : rules.Classify(fresh);
        if (verdict == StaleVerdict.Stale && again!.Reasons.Any(reason => reason != AdminStaleReason.Expired))
        {
            var recheck = await exact.ReadAsync([again], localRead: true, ExactBudget, cancellationToken);
            (verdict, again) = recheck.LastSignIns.TryGetValue(item.Id, out var newest)
                ? rules.Classify(fresh!, newest, exactKnown: true)
                : again.Reasons.Contains(AdminStaleReason.Expired) ? (verdict, again with { Reasons = [AdminStaleReason.Expired] }) : (StaleVerdict.NotStale, null);
        }

        if (fresh is null || verdict != StaleVerdict.Stale || again!.Item.IsProtected || !InOus(plan.Ous, fresh))
        {
            return Skip("It changed since the search (it signed in, became protected, moved or was excluded), or not every domain controller confirmed it's unused, so it was left alone.",
                "it changed since the search, or its last sign-in couldn't be confirmed again on every domain controller");
        }

        // A sign-in the final read found (still long enough ago to leave it stale) is newer than the warning too.
        if (warning is not null && again!.Reasons.Any(reason => reason != AdminStaleReason.Expired) && !warning.Holds(item.Id, again.LastSignIn, now))
        {
            return Skip("It was signed in to since its owner was warned, so it was left alone; they're warned again if it stays unused.",
                "it was signed in to since the warning");
        }

        AdminChangeOutcome outcome;
        if (current.ScheduledAction == AdminCleanupMode.Disable)
        {
            var flags = fresh.Number("userAccountControl")!.Value;
            outcome = await directory.DisableAsync(item.Id, flags, cancellationToken);
        }
        else if (AdminLifecycle.AdminLifecycleText.RdnType(PlainDn(fresh)) is not null)
        {
            // Its own RDN as the DN escapes it, so a name such as "CN=\ Alice\ " keeps the spaces a decoded one would lose.
            outcome = await directory.MoveAsync(item.Id, LdapDn.Split(PlainDn(fresh))[0], plan.MoveTo!, cancellationToken);
        }
        else
        {
            return Skip("Its name couldn't be read.", "its distinguished name couldn't be parsed");
        }

        if (outcome == AdminChangeOutcome.Done)
        {
            state.Warned.Remove(sid);
        }

        var reasons = string.Join(", ", candidate.Reasons);
        var destination = current.MoveTo?.Trim() ?? string.Empty;
        switch (outcome)
        {
            case AdminChangeOutcome.Done when current.ScheduledAction == AdminCleanupMode.Disable:
                LogDisabled(logger, label, reasons);
                return (AdminCleanupOutcome.Disabled, null);
            case AdminChangeOutcome.Done:
                LogMoved(logger, label, destination, reasons);
                return (AdminCleanupOutcome.Moved, null);
            case AdminChangeOutcome.Conflict:
                return Skip("It changed while SHIP was changing it, so it was left alone.", "it changed meanwhile");
            default:
                LogChangeFailed(logger, label, outcome);
                return (AdminCleanupOutcome.Failed, "Active Directory refused the change. The broker's event log has the details.");
        }
    }

    private async Task<(AdminCleanupOutcome, string?)> WarnAsync(
        CleanupPolicy current, CleanupState state, StaleCandidate candidate, string label, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var entry = candidate.Entry;
        var addresses = WarningAddresses(entry);
        if (addresses.Count == 0)
        {
            LogSkipped(logger, label, "it couldn't be warned (no address to send to, or mail or the Notifications settings aren't usable)");
            return (AdminCleanupOutcome.Skipped, "Its owner couldn't be warned (no address to send to, or mail isn't set up), so it was left alone.");
        }

        var actsOn = now.AddDays(current.WarnDays);
        var values = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [MailTemplates.DisplayName] = entry.Text("displayName") ?? candidate.Item.Name,
            [MailTemplates.Username] = candidate.Item.SamAccountName ?? candidate.Item.Name,
            [MailTemplates.LastSignIn] = candidate.LastSignIn is { } last ? $"since {Day(last)}" : "since it was created",
            [MailTemplates.Action] = current.ScheduledAction == AdminCleanupMode.Disable ? "disabled" : "moved out of use",
            [MailTemplates.ActsOn] = Day(actsOn),
            [MailTemplates.ContactText] = notifications.CurrentOrNull()?.ContactText?.Trim() is { Length: > 0 } contact ? contact : null,
        };
        Exception? failure = null;
        foreach (var address in addresses)
        {
            failure = await SecurityNoticeSender.TrySendAsync(mailer, composer.Compose(MailTemplateKind.StaleAccountWarning, address, values), [], timeProvider, cancellationToken);
            if (failure is null)
            {
                state.Warned[candidate.Sid] = new CleanupWarning(now, candidate.Item.Id, candidate.LastSignIn, LastSignInKept: true);
                var day = Day(actsOn);
                LogWarned(logger, label, day);
                return (AdminCleanupOutcome.Warned, $"Its owner was told it changes from {day} unless they sign in.");
            }
        }

        LogWarningFailed(logger, failure!, label);
        return (AdminCleanupOutcome.Skipped, "The warning email couldn't be sent, so it was left alone. It's tried again on the next run.");
    }

    private async Task EmailReportAsync(CleanupPolicy current, CleanupReport report, bool saved, CancellationToken cancellationToken)
    {
        var to = current.ReportTo.Select(NotificationAddresses.Usable).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (to.Count == 0 || !mailer.IsConfigured)
        {
            return;
        }

        var summary = report.Summary;
        // A report that wasn't kept can't be opened: no link to it.
        var link = saved && portal.Current is { } site ? new Uri(site, $"admin/stale/runs/{summary.Id:D}").AbsoluteUri : null;
        var did = summary.Mode == AdminCleanupMode.ReportOnly
            ? "Nothing was changed: scheduled runs only report here, so review them and act from the report."
            : $"{summary.Changed} were {(summary.Mode == AdminCleanupMode.Disable ? "disabled" : "moved")}, {summary.Warned} warned first, {summary.Skipped} left alone and {summary.Failed} failed; {summary.Left} wait for the next run.";
        var incomplete = (summary.Truncated ? " More objects matched than a run looks at, so the list is incomplete." : string.Empty) +
            (summary.Unlisted > 0 ? $" The report lists {summary.Found - summary.Unlisted:N0} of them (it keeps at most {CleanupState.MaxEntries:N0}); the other {summary.Unlisted:N0} aren't in it." : string.Empty) +
            (saved ? string.Empty : " The report couldn't be saved on the broker, so there's none to open (event 7653 in the broker's event log says why).");
        var values = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [MailTemplates.When] = summary.Started.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture),
            [MailTemplates.Found] = summary.Found == 1 ? "1 stale account" : $"{summary.Found:N0} stale accounts",
            [MailTemplates.Summary] = did + incomplete,
            [MailTemplates.ReviewLink] = link,
        };
        foreach (var address in to)
        {
            if (await SecurityNoticeSender.TrySendAsync(mailer, composer.Compose(MailTemplateKind.CleanupReport, address, values), [], timeProvider, cancellationToken) is { } failure)
            {
                LogReportMailFailed(logger, failure, summary.Id);
            }
        }
    }

    private static string PlainDn(AdminEntry entry) => AdminObjectText.ParseLink(entry.DistinguishedName).DistinguishedName;

    // Compared the way LDAP does, so OU=Staff\2C East in the policy is the directory's OU=Staff\, East.
    private static bool InOus(IReadOnlyList<string> ous, AdminEntry entry) => ous.Any(ou => LdapDn.IsWithin(PlainDn(entry), ou));

    /// <summary>
    /// Whether a run could change this account at all, before every DC is asked about it: inside its OUs, not protected, and
    /// (for a user who must be warned first and has no warning that still counts) with an address to warn. An expired user
    /// needs no warning once every DC rules out a recent sign-in, so it's asked about either way. <see cref="ActAsync"/> checks
    /// it all again.
    /// </summary>
    private bool MayChange(CleanupPolicy current, IReadOnlyList<string> ous, CleanupState state, StaleCandidate candidate, DateTimeOffset now) =>
        InOus(ous, candidate.Entry) && !candidate.Item.IsProtected &&
        (current.WarnDays == 0 || candidate.Item.Kind != AdminObjectKind.User || candidate.Reasons.Contains(AdminStaleReason.Expired) ||
         (state.Warned.TryGetValue(candidate.Sid, out var warning) && warning.Holds(candidate.Item.Id, candidate.LastSignIn, now)) ||
         WarningAddresses(candidate.Entry).Count > 0);

    private IReadOnlyList<string> WarningAddresses(AdminEntry entry) =>
        notifications.CurrentOrNull() is { } notify && mailer.IsConfigured
            ? NotificationAddresses.For(notify.SendTo, entry.Texts(ProfileAttributes.RecoveryEmail).FirstOrDefault(address => address.Contains('@', StringComparison.Ordinal)), entry.Text("mail"))
            : [];

    private static string Day(DateTimeOffset when) => when.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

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
            last = CleanupState.Parse(store.Read()).LastRunDate;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            // The run itself reports it (and does nothing).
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

    private bool TrySave(CleanupState state)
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

    private sealed record Plan(StaleRules Rules, StaleScan Scan, IReadOnlyList<string> Ous, string? MoveTo, IReadOnlyList<string> GroupNames)
    {
        /// <summary>The directory write lock was busy once this run: the remaining accounts wait for the next one.</summary>
        public bool WritesBusy { get; set; }
    }

    [LoggerMessage(EventId = 7642, Level = LogLevel.Information, Message = "Stale account cleanup ({Trigger}, {Mode}): {Count} stale accounts found.")]
    private static partial void LogStarted(ILogger logger, AdminCleanupTrigger trigger, AdminCleanupMode mode, int count);

    [LoggerMessage(EventId = 7643, Level = LogLevel.Information, Message = "Stale account cleanup ({Trigger}, {Mode}) finished: {Found} found, {Warned} warned, {Changed} changed, {Skipped} left alone, {Failed} failed, {Left} left for the next run, {Excluded} excluded. Report {Report}.")]
    private static partial void LogFinished(ILogger logger, AdminCleanupTrigger trigger, AdminCleanupMode mode, int found, int warned, int changed, int skipped, int failed, int left, int excluded, Guid report);

    [LoggerMessage(EventId = 7644, Level = LogLevel.Warning, Message = "Stale account cleanup ({Trigger}) refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, AdminCleanupTrigger trigger, string reason);

    [LoggerMessage(EventId = 7645, Level = LogLevel.Error, Message = "Stale account cleanup ({Trigger}) failed.")]
    private static partial void LogRunFailed(ILogger logger, Exception exception, AdminCleanupTrigger trigger);

    [LoggerMessage(EventId = 7646, Level = LogLevel.Information, Message = "Stale account cleanup disabled {Target} with the broker's rights ({Reasons}).")]
    private static partial void LogDisabled(ILogger logger, string target, string reasons);

    [LoggerMessage(EventId = 7647, Level = LogLevel.Information, Message = "Stale account cleanup moved {Target} to {Destination} with the broker's rights ({Reasons}).")]
    private static partial void LogMoved(ILogger logger, string target, string destination, string reasons);

    [LoggerMessage(EventId = 7648, Level = LogLevel.Warning, Message = "Stale account cleanup left {Target} alone: {Reason}.")]
    private static partial void LogSkipped(ILogger logger, string target, string reason);

    [LoggerMessage(EventId = 7649, Level = LogLevel.Error, Message = "Stale account cleanup couldn't change {Target}: {Outcome}.")]
    private static partial void LogChangeFailed(ILogger logger, string target, AdminChangeOutcome outcome);

    [LoggerMessage(EventId = 7650, Level = LogLevel.Information, Message = "Stale account cleanup warned the owner of {Target} that it changes from {ActsOn} unless they sign in.")]
    private static partial void LogWarned(ILogger logger, string target, string actsOn);

    [LoggerMessage(EventId = 7651, Level = LogLevel.Error, Message = "Stale account cleanup couldn't send the warning for {Target}, so it was left alone.")]
    private static partial void LogWarningFailed(ILogger logger, Exception exception, string target);

    [LoggerMessage(EventId = 7652, Level = LogLevel.Error, Message = "The stale account cleanup state can't be read, so scheduled runs stop until it's fixed or removed: {Reason}")]
    private static partial void LogStateUnreadable(ILogger logger, Exception exception, string reason);

    [LoggerMessage(EventId = 7653, Level = LogLevel.Error, Message = "The stale account cleanup state couldn't be saved: {Reason}")]
    private static partial void LogStateNotSaved(ILogger logger, Exception exception, string reason);

    [LoggerMessage(EventId = 7654, Level = LogLevel.Error, Message = "The email about stale account cleanup report {Report} couldn't be sent.")]
    private static partial void LogReportMailFailed(ILogger logger, Exception exception, Guid report);
}
