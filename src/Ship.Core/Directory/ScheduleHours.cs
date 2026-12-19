using System.Globalization;

namespace Ship.Core.Directory;

/// <summary>One window of a named schedule: on these days (local time), from one whole hour to a later one.</summary>
/// <param name="FromHour">The first allowed hour, 0 to 23.</param>
/// <param name="ToHour">The hour it ends, 1 to 24 (24 is midnight at the end of the day); always after <paramref name="FromHour"/>.</param>
public sealed record ScheduleWindow(IReadOnlySet<DayOfWeek> Days, int FromHour, int ToHour)
{
    /// <summary>Whether the window allows the minute <paramref name="minuteOfDay"/> (0 to 1439) on <paramref name="day"/>.</summary>
    public bool Allows(DayOfWeek day, int minuteOfDay) => Days.Contains(day) && minuteOfDay >= FromHour * 60 && minuteOfDay < ToHour * 60;
}

/// <summary>
/// Named schedules ("School nights: Sun-Thu 07:00-21:00") as logonHours. Schedules are written in a household's local time,
/// and Active Directory keeps logonHours as 168 bits indexed from Sunday 00:00 UTC, so a schedule becomes a different value
/// whenever the time zone's offset changes (daylight saving time). <see cref="Week"/> works the value out for the UTC week
/// that holds a given moment, from that week's real dates, so the hours on each side of a change in that week are right;
/// the broker writes it again when the next week's value differs.
/// </summary>
public static class ScheduleHours
{
    private static readonly string[] DayNames = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

    /// <summary>Sunday 00:00 UTC of the week holding <paramref name="moment"/>, the start logonHours counts from.</summary>
    public static DateTimeOffset WeekStart(DateTimeOffset moment)
    {
        var utc = moment.ToUniversalTime();
        return new DateTimeOffset(utc.Date, TimeSpan.Zero).AddDays(-(int)utc.DayOfWeek);
    }

    /// <summary>
    /// Whether <paramref name="windows"/> allow the local time at <paramref name="moment"/> in <paramref name="zone"/>.
    /// </summary>
    public static bool AllowsAt(IReadOnlyList<ScheduleWindow> windows, TimeZoneInfo zone, DateTimeOffset moment)
    {
        ArgumentNullException.ThrowIfNull(windows);
        ArgumentNullException.ThrowIfNull(zone);
        var local = TimeZoneInfo.ConvertTime(moment, zone);
        var minute = (local.Hour * 60) + local.Minute;
        return windows.Any(window => window.Allows(local.DayOfWeek, minute));
    }

    /// <summary>
    /// The week of hours (indexed from Sunday 00:00 UTC, as <see cref="AccountRestrictions.Hours"/>) that
    /// <paramref name="windows"/> allow in <paramref name="zone"/>, for the UTC week holding <paramref name="moment"/>. A UTC
    /// hour is allowed only when every minute of it is allowed locally, so in a time zone that isn't a whole number of hours
    /// from UTC the hours at each end of a window are left out rather than given away.
    /// </summary>
    public static bool[] Week(IReadOnlyList<ScheduleWindow> windows, TimeZoneInfo zone, DateTimeOffset moment)
    {
        ArgumentNullException.ThrowIfNull(windows);
        ArgumentNullException.ThrowIfNull(zone);
        var start = WeekStart(moment);
        var hours = new bool[AccountRestrictions.HoursPerWeek];
        for (var i = 0; i < hours.Length; i++)
        {
            var from = start.AddHours(i);
            hours[i] = AllowsAt(windows, zone, from) && AllowsAt(windows, zone, from.AddMinutes(59));
        }

        return hours;
    }

    /// <summary>
    /// <paramref name="week"/> (for the UTC week holding <paramref name="now"/>) with every hour that overlaps
    /// <paramref name="from"/> to <paramref name="until"/> allowed too, for a temporary extension. logonHours repeats every
    /// week, so an extension that runs past Sunday 00:00 UTC also sets the first hours of the week (they come next).
    /// </summary>
    public static bool[] Extend(IReadOnlyList<bool> week, DateTimeOffset now, DateTimeOffset from, DateTimeOffset until)
    {
        ArgumentNullException.ThrowIfNull(week);
        var start = WeekStart(now);
        var hours = week.ToArray();
        for (var i = 0; i < hours.Length; i++)
        {
            var hour = start.AddHours(i);
            if (Overlaps(hour) || Overlaps(hour.AddDays(7)))
            {
                hours[i] = true;
            }
        }

        return hours;

        bool Overlaps(DateTimeOffset hour) => hour < until && hour.AddHours(1) > from;
    }

    /// <summary>
    /// The days a schedule names, such as <c>Sun-Thu</c>, <c>Fri,Sat</c> or <c>Mon-Fri, Sun</c>: three-letter English day
    /// names (any case), single days or ranges that may wrap around the week (<c>Fri-Mon</c>). Null when it isn't one.
    /// </summary>
    public static IReadOnlySet<DayOfWeek>? ParseDays(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > 64)
        {
            return null;
        }

        var days = new HashSet<DayOfWeek>();
        foreach (var part in text.Split(',', StringSplitOptions.TrimEntries))
        {
            var ends = part.Split('-', StringSplitOptions.TrimEntries);
            if (ends.Length is < 1 or > 2 || ends.Any(end => Day(end) is null))
            {
                return null;
            }

            var first = Day(ends[0])!.Value;
            var last = Day(ends[^1])!.Value;
            for (var day = (int)first; ; day = (day + 1) % 7)
            {
                days.Add((DayOfWeek)day);
                if (day == (int)last)
                {
                    break;
                }
            }
        }

        return days;

        static DayOfWeek? Day(string name)
        {
            var index = Array.IndexOf(DayNames, name.ToLowerInvariant());
            return index < 0 ? null : (DayOfWeek)index;
        }
    }

    /// <summary>A whole hour written as <c>HH:00</c> (00:00 to 24:00), or null when it isn't one.</summary>
    public static int? ParseHour(string? text) =>
        text is { Length: 5 } && text[2] == ':' && text[3..] == "00" &&
        int.TryParse(text[..2], NumberStyles.None, CultureInfo.InvariantCulture, out var hour) && hour is >= 0 and <= 24
            ? hour
            : null;

    /// <summary>The days as a schedule shows them, such as "Sun-Thu" or "Fri, Sat".</summary>
    public static string DescribeDays(IReadOnlySet<DayOfWeek> days)
    {
        ArgumentNullException.ThrowIfNull(days);
        if (days.Count == 7)
        {
            return "Every day";
        }

        // Runs of days in week order, starting after a day that isn't there so a run over the weekend stays whole.
        var start = Enumerable.Range(0, 7).FirstOrDefault(day => !days.Contains((DayOfWeek)day));
        var runs = new List<string>();
        var runStart = -1;
        for (var i = 1; i <= 7; i++)
        {
            var day = (start + i) % 7;
            if (days.Contains((DayOfWeek)day) && runStart < 0)
            {
                runStart = day;
            }

            var next = (day + 1) % 7;
            if (runStart >= 0 && (!days.Contains((DayOfWeek)next) || i == 7))
            {
                runs.Add(runStart == day ? Name(day) : $"{Name(runStart)}-{Name(day)}");
                runStart = -1;
            }
        }

        return string.Join(", ", runs);

        static string Name(int day) => CultureInfo.InvariantCulture.TextInfo.ToTitleCase(DayNames[day]);
    }
}
