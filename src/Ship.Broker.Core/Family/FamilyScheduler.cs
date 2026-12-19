using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// The background side of family accounts, run every minute by <see cref="FamilyWorker"/> while family accounts are on:
/// <list type="bullet">
/// <item>takes back extensions that ended, and writes a kid's hours again when the week (and with it daylight saving time)
/// changes what they should be. These writes run as the person who last set the kid's hours or granted the extension (S4U),
/// after checking they still may: still an admin, or still the kid's parent with parents allowed to manage. If they can't,
/// nothing is written and the Family page says so. Hours changed outside SHIP are left alone (event 7667) until an admin
/// applies them again;</item>
/// <item>bedtime, only while <see cref="FamilyPolicy.Bedtime"/> is on and an admin turned it on for the kid: when the kid's
/// hours (or an extension) end, the account is disabled with the broker's own rights; when they start, it's enabled again,
/// but only if bedtime disabled it, and never while it's paused. Like scheduled cleanup, nobody is signed in to act as, so
/// these use the broker's rights, narrowed by SHIP to exactly this: accounts inside <see cref="FamilyPolicy.KidOus"/> that
/// pass every family check (not protected, an admin or on the helpdesk, read again right before), and only the disabled
/// flag, swapped on the exact value read.</item>
/// </list>
/// Everything happens under the directory write lock, so it never runs at the same time as a change from the portal.
/// </summary>
public sealed partial class FamilyScheduler(
    FamilyActions actions,
    IAccountDirectory accounts,
    IAdminDirectory adminDirectory,
    DirectoryWriteLock writes,
    IOptionsMonitor<AdminPolicy> adminPolicy,
    TimeProvider timeProvider,
    ILogger<FamilyScheduler> logger)
{
    /// <summary>The audit scope's operation for the scheduler's work.</summary>
    public const string RunOperation = "family.schedule";

    /// <summary>A change that failed isn't tried again sooner than this, so the event log isn't written every minute.</summary>
    public static readonly TimeSpan RetryDelay = TimeSpan.FromMinutes(15);

    private int _stateBroken;

    /// <summary>Looks at every kid SHIP remembers once. Does nothing while family accounts are off or the state can't be read.</summary>
    public async Task TickAsync(CancellationToken cancellationToken)
    {
        if (actions.Gate.PolicyOrNull is not { Enabled: true } policy || !actions.Kids.Directory.FamilyAvailable || actions.Gate.Zone(policy) is not { } zone)
        {
            return;
        }

        using var scope = AuditScope.Current is null ? AuditScope.Begin(logger, RunOperation) : null;
        using var lease = await writes.TryEnterAsync(TimeSpan.FromSeconds(30), cancellationToken);
        if (lease is null)
        {
            return;
        }

        FamilyState state;
        try
        {
            state = FamilyState.Parse(actions.Store.Read());
            Volatile.Write(ref _stateBroken, 0);
        }
        catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException)
        {
            if (Interlocked.Exchange(ref _stateBroken, 1) == 0)
            {
                LogStateUnreadable(logger, ex);
            }

            return;
        }

        var now = timeProvider.GetUtcNow();
        var changed = false;
        foreach (var (id, kid) in state.Kids.ToList())
        {
            if (kid.RetryAfter is { } retry && retry > now)
            {
                continue;
            }

            using var focus = AuditScope.Focus([(id, kid.Sid)]);
            changed |= await ProcessAsync(policy, zone, state, id, kid, now, cancellationToken);
        }

        if (changed)
        {
            actions.TrySave(state);
        }
    }

    private async Task<bool> ProcessAsync(FamilyPolicy policy, TimeZoneInfo zone, FamilyState state, Guid id, FamilyKidState kid, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var entry = await actions.Kids.ReadAsync(id, policy, cancellationToken);
        if (entry is null || !string.Equals(entry.Sid, kid.Sid, StringComparison.OrdinalIgnoreCase))
        {
            LogForgotten(logger, id);
            state.Kids.Remove(id);
            return true;
        }

        var changed = false;
        if (kid.ExtensionUntil is { } until && until <= now)
        {
            (kid.ExtensionFrom, kid.ExtensionUntil, kid.ExtendedBy) = (null, null, null);
            changed = true;
        }

        if (!kid.HoursStopped)
        {
            changed |= await HoursAsync(policy, zone, entry, kid, now, cancellationToken);
        }

        changed |= await BedtimeAsync(policy, zone, entry, kid, now, cancellationToken);
        return changed;
    }

    /// <summary>Writes the kid's hours when they should differ from what SHIP wrote last.</summary>
    private async Task<bool> HoursAsync(FamilyPolicy policy, TimeZoneInfo zone, FamilyKidEntry entry, FamilyKidState kid, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var desired = FamilyHours.Desired(kid, policy, zone, now, out var managed);
        if (!managed || !kid.HasWritten || desired == kid.Written)
        {
            return false;
        }

        if (!entry.LogonHoursUnreadable && entry.LogonHours == desired)
        {
            // Already as it should be (written before the state was saved): only the state catches up.
            kid.Written = desired;
            return true;
        }

        if (entry.LogonHoursUnreadable || entry.LogonHours != kid.Written)
        {
            LogChangedOutside(logger, entry.Label);
            (kid.HoursStopped, kid.Problem) = (true, "Its sign-in hours were changed outside SHIP, so SHIP left them alone. Apply its schedule again to manage them.");
            return true;
        }

        var (actor, reason, problem) = await ActorAsync(policy, entry, kid.Actor, cancellationToken);
        if (actor is null)
        {
            return Postpone(kid, now, entry.Label, "write its sign-in hours", reason!, problem!);
        }

        var outcome = await actions.WriteHoursAsync(actor, entry, desired, cancellationToken);
        if (outcome != AdminChangeOutcome.Done)
        {
            return Postpone(kid, now, entry.Label, "write its sign-in hours", $"Active Directory answered {outcome}",
                "SHIP couldn't write its sign-in hours (Active Directory refused). It tries again every 15 minutes.");
        }

        LogHoursWritten(logger, entry.Label, actor.SamAccountName);
        (kid.Written, kid.RetryAfter, kid.Problem) = (desired, null, null);
        return true;
    }

    /// <summary>Disables the kid at the end of their hours and enables them at the start, with the broker's rights, when bedtime is on.</summary>
    private async Task<bool> BedtimeAsync(FamilyPolicy policy, TimeZoneInfo zone, FamilyKidEntry entry, FamilyKidState kid, DateTimeOffset now, CancellationToken cancellationToken)
    {
        if (kid.Paused)
        {
            // Someone enabled it while it was paused: the pause is over, so a later disable of theirs can't be unpaused here.
            if (entry.UserAccountControl is not null && !entry.Disabled)
            {
                (kid.PausedAt, kid.PausedBy) = (null, null);
                return true;
            }

            return false;
        }

        var bedtime = policy.Bedtime && kid.Bedtime && kid.Mode != FamilyHoursMode.NotManaged;
        var allowed = FamilyHours.AllowedAt(kid, policy, zone, now);
        var off = bedtime && allowed == false;
        if (off == kid.AtBedtime)
        {
            // Someone enabled it during bedtime: it's theirs now, so a later disable of theirs is never undone in the morning.
            if (kid.AtBedtime && entry.UserAccountControl is not null && !entry.Disabled)
            {
                kid.AtBedtime = false;
                return true;
            }

            return false;
        }

        // Enabled again only when bedtime disabled it; an account someone else enabled meanwhile just loses the mark, and one
        // someone else disabled before bedtime is never marked (so never enabled by it).
        if (entry.UserAccountControl is null || entry.Disabled == off)
        {
            if (!off && entry.Disabled && entry.UserAccountControl is null)
            {
                return Postpone(kid, now, entry.Label, "end bedtime", "userAccountControl couldn't be read", "SHIP couldn't read whether the account is enabled.");
            }

            kid.AtBedtime = false;
            return true;
        }

        if (await actions.Kids.RefusalAsync(entry, policy, cancellationToken) is { } reason)
        {
            LogBedtimeSkipped(logger, entry.Label, reason);
            return Postpone(kid, now, entry.Label, off ? "start bedtime" : "end bedtime", reason, $"Bedtime left it alone: {reason}.");
        }

        var outcome = await actions.Kids.Directory.SetDisabledAsync(entry.Id, entry.UserAccountControl.Value, off, cancellationToken);
        if (outcome != AdminChangeOutcome.Done)
        {
            return Postpone(kid, now, entry.Label, off ? "start bedtime" : "end bedtime", $"Active Directory answered {outcome}",
                "Bedtime couldn't change the account (Active Directory refused). It tries again every 15 minutes.");
        }

        if (off)
        {
            LogBedtimeStarted(logger, entry.Label);
        }
        else
        {
            LogBedtimeEnded(logger, entry.Label);
        }

        (kid.AtBedtime, kid.RetryAfter) = (off, null);
        if (!kid.HoursStopped)
        {
            kid.Problem = null;
        }

        return true;
    }

    /// <summary>The account a background write runs as, once it's clear they still may; otherwise why not (for the log and the admin).</summary>
    private async Task<(DirectoryAccount? Account, string? Reason, string? Problem)> ActorAsync(
        FamilyPolicy policy, FamilyKidEntry entry, FamilyActor? actor, CancellationToken cancellationToken)
    {
        if (await actions.Kids.RefusalAsync(entry, policy, cancellationToken) is { } reason)
        {
            return (null, reason, $"SHIP won't manage this account anymore: {reason}.");
        }

        var account = actor is null ? null : await accounts.FindBySidAsync(actor.Sid, cancellationToken);
        if (actor is null || account is null || !AccountPolicy.CanSignIn(account))
        {
            return (null, "whoever set its hours can't be found or is disabled", "Whoever set its hours can't be found or is disabled. Apply its schedule again.");
        }

        var mayStill = actor.Admin
            ? adminPolicy.CurrentOrNull() is { ConsoleEnabled: true } admin && await adminDirectory.IsMemberOfGroupAsync(account, admin.Group!.Trim(), cancellationToken)
            : policy.ParentsCanManage && FamilyKids.IsParentOf(entry, account) && !FamilyKids.InKidOus(account.DistinguishedName, policy);
        return mayStill
            ? (account, null, null)
            : (null, $"{account.SamAccountName} may no longer change it", $"{account.SamAccountName} set its hours and may no longer change them. Apply its schedule again.");
    }

    private bool Postpone(FamilyKidState kid, DateTimeOffset now, string label, string what, string reason, string problem)
    {
        LogPostponed(logger, label, what, reason);
        kid.RetryAfter = now + RetryDelay;
        if (!kid.HoursStopped)
        {
            kid.Problem = problem;
        }

        return true;
    }

    [LoggerMessage(EventId = 7665, Level = LogLevel.Information, Message = "Family accounts: the sign-in hours of {Target} were written again (an extension ended, or the week changed them), as {Actor}.")]
    private static partial void LogHoursWritten(ILogger logger, string target, string actor);

    [LoggerMessage(EventId = 7667, Level = LogLevel.Warning, Message = "Family accounts: the sign-in hours of {Target} were changed outside SHIP, so the scheduler left them alone until an admin applies them again.")]
    private static partial void LogChangedOutside(ILogger logger, string target);

    [LoggerMessage(EventId = 7668, Level = LogLevel.Information, Message = "Family accounts: bedtime disabled {Target} (its hours ended).")]
    private static partial void LogBedtimeStarted(ILogger logger, string target);

    [LoggerMessage(EventId = 7669, Level = LogLevel.Information, Message = "Family accounts: bedtime enabled {Target} again (its hours started).")]
    private static partial void LogBedtimeEnded(ILogger logger, string target);

    [LoggerMessage(EventId = 7670, Level = LogLevel.Warning, Message = "Family accounts: bedtime refused for {Target}: {Reason}.")]
    private static partial void LogBedtimeSkipped(ILogger logger, string target, string reason);

    [LoggerMessage(EventId = 7671, Level = LogLevel.Warning, Message = "Family accounts: the scheduler couldn't {What} for {Target}: {Reason}. It tries again in 15 minutes.")]
    private static partial void LogPostponed(ILogger logger, string target, string what, string reason);

    [LoggerMessage(EventId = 7673, Level = LogLevel.Information, Message = "Family accounts: {Target} doesn't exist anymore (or is another account now), so SHIP forgot it.")]
    private static partial void LogForgotten(ILogger logger, Guid target);

    [LoggerMessage(EventId = 7662, Level = LogLevel.Error, Message = "Family accounts: family.json can't be read, so nothing that needs it is done until it's fixed or deleted.")]
    private static partial void LogStateUnreadable(ILogger logger, Exception exception);
}
