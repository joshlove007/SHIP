using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Family;

/// <summary>A kid's sign-in hours as SHIP manages them: what logonHours should hold now, and whether they may sign in.</summary>
public static class FamilyHours
{
    /// <summary>The windows of the kid's schedules, or null when one of them isn't in the settings (anymore) or doesn't parse.</summary>
    public static IReadOnlyList<ScheduleWindow>? Windows(IReadOnlyList<string> names, FamilyPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(names);
        ArgumentNullException.ThrowIfNull(policy);
        var windows = new List<ScheduleWindow>();
        foreach (var name in names)
        {
            if (policy.Schedule(name)?.Window is not { } window)
            {
                return null;
            }

            windows.Add(window);
        }

        return windows;
    }

    /// <summary>Whether the kid's schedules are all in the settings (always, for hours that aren't named schedules).</summary>
    public static bool SchedulesKnown(FamilyKidState kid, FamilyPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(kid);
        return kid.Mode != FamilyHoursMode.Schedule || Windows(kid.Schedules, policy) is not null;
    }

    /// <summary>
    /// Whether the kid's logonHours, as just read, were changed outside SHIP: marked so by the scheduler, unreadable, or no
    /// longer what SHIP wrote last.
    /// </summary>
    public static bool ChangedOutside(FamilyKidState known, FamilyKidEntry kid)
    {
        ArgumentNullException.ThrowIfNull(known);
        ArgumentNullException.ThrowIfNull(kid);
        return known.HoursStopped || kid.LogonHoursUnreadable || (known.HasWritten && kid.LogonHours != known.Written);
    }

    /// <summary>
    /// What logonHours should hold for the kid at <paramref name="now"/> (normalized hex, null for any time), with an
    /// extension that's still going added. <paramref name="known"/> is false when SHIP doesn't manage the kid's hours, or a
    /// schedule they had is gone from the settings: then nothing should be written.
    /// </summary>
    public static string? Desired(FamilyKidState kid, FamilyPolicy policy, TimeZoneInfo zone, DateTimeOffset now, out bool known)
    {
        ArgumentNullException.ThrowIfNull(kid);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(zone);
        bool[] week;
        switch (kid.Mode)
        {
            case FamilyHoursMode.Schedule when Windows(kid.Schedules, policy) is { } windows:
                week = ScheduleHours.Week(windows, zone, now);
                break;
            case FamilyHoursMode.Custom:
                week = AccountRestrictions.Hours(kid.Custom);
                break;
            default:
                known = false;
                return null;
        }

        known = true;
        if (kid.ExtensionUntil is { } until && until > now)
        {
            week = ScheduleHours.Extend(week, now, kid.ExtensionFrom ?? now, until);
        }

        return AccountRestrictions.LogonHours(week);
    }

    /// <summary>Whether the kid's hours (and an extension) allow signing in at <paramref name="now"/>; null when SHIP doesn't manage them.</summary>
    public static bool? AllowedAt(FamilyKidState kid, FamilyPolicy policy, TimeZoneInfo zone, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(kid);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(zone);
        if (kid.ExtensionUntil is { } until && until > now && kid.Mode != FamilyHoursMode.NotManaged)
        {
            return true;
        }

        return kid.Mode switch
        {
            FamilyHoursMode.Schedule => Windows(kid.Schedules, policy) is { } windows ? ScheduleHours.AllowsAt(windows, zone, now) : null,
            FamilyHoursMode.Custom => AccountRestrictions.Hours(kid.Custom)[HourOfWeek(now)],
            _ => null,
        };
    }

    /// <summary>When <see cref="AllowedAt"/> next changes, within about a week; null when it doesn't or isn't known.</summary>
    public static DateTimeOffset? NextChange(FamilyKidState kid, FamilyPolicy policy, TimeZoneInfo zone, DateTimeOffset now)
    {
        if (AllowedAt(kid, policy, zone, now) is not { } allowed)
        {
            return null;
        }

        // An extension that ends outside the kid's own hours ends exactly then, not on the next quarter hour.
        if (kid.ExtensionUntil is { } until && until > now && AllowedAt(kid, policy, zone, until) == false)
        {
            return until;
        }

        const long Quarter = TimeSpan.TicksPerMinute * 15;
        var start = new DateTimeOffset(now.UtcTicks - (now.UtcTicks % Quarter), TimeSpan.Zero);
        for (var i = 1; i <= 8 * 24 * 4; i++)
        {
            var at = start.AddMinutes(15 * i);
            if (AllowedAt(kid, policy, zone, at) != allowed)
            {
                return at;
            }
        }

        return null;
    }

    /// <summary>The index of <paramref name="moment"/>'s hour in logonHours (from Sunday 00:00 UTC).</summary>
    public static int HourOfWeek(DateTimeOffset moment)
    {
        var utc = moment.ToUniversalTime();
        return ((int)utc.DayOfWeek * 24) + utc.Hour;
    }
}
