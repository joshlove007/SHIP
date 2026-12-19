using Ship.Core.Directory;

namespace Ship.Tests;

public class ScheduleHoursTests
{
    private static readonly TimeZoneInfo Chicago = TimeZoneInfo.FindSystemTimeZoneById("America/Chicago");

    private static readonly ScheduleWindow SchoolNights = new(ScheduleHours.ParseDays("Sun-Thu")!, 7, 21);

    private static int Hour(DayOfWeek day, int utcHour) => ((int)day * 24) + utcHour;

    [Fact]
    public void A_schedule_moves_with_the_time_zone_and_daylight_saving_time()
    {
        // January: Chicago is UTC-6, so 07:00 to 21:00 Sunday is 13:00 Sunday to 03:00 Monday in UTC.
        var winter = ScheduleHours.Week([SchoolNights], Chicago, new DateTimeOffset(2027, 1, 14, 12, 0, 0, TimeSpan.Zero));
        Assert.False(winter[Hour(DayOfWeek.Sunday, 12)]);
        Assert.True(winter[Hour(DayOfWeek.Sunday, 13)]);
        Assert.True(winter[Hour(DayOfWeek.Monday, 2)]);
        Assert.False(winter[Hour(DayOfWeek.Monday, 3)]);
        // Thursday evening ends early on Friday in UTC; Friday and Saturday themselves aren't school nights.
        Assert.True(winter[Hour(DayOfWeek.Friday, 2)]);
        Assert.False(winter[Hour(DayOfWeek.Friday, 13)]);
        Assert.False(winter[Hour(DayOfWeek.Saturday, 13)]);
        Assert.Equal(5 * 14, winter.Count(allowed => allowed));

        // July: UTC-5, an hour earlier in UTC.
        var summer = ScheduleHours.Week([SchoolNights], Chicago, new DateTimeOffset(2027, 7, 15, 12, 0, 0, TimeSpan.Zero));
        Assert.True(summer[Hour(DayOfWeek.Sunday, 12)]);
        Assert.False(summer[Hour(DayOfWeek.Monday, 2)]);
        Assert.NotEqual(AccountRestrictions.LogonHours(winter), AccountRestrictions.LogonHours(summer));
    }

    [Fact]
    public void The_week_daylight_saving_time_starts_uses_each_day_s_own_offset()
    {
        // Daylight saving time starts on Sunday 14 March 2027 at 02:00 in Chicago; the week before is still on UTC-6.
        var before = ScheduleHours.Week([SchoolNights], Chicago, new DateTimeOffset(2027, 3, 10, 12, 0, 0, TimeSpan.Zero));
        Assert.True(before[Hour(DayOfWeek.Sunday, 13)]);
        Assert.False(before[Hour(DayOfWeek.Sunday, 12)]);

        var week = ScheduleHours.Week([SchoolNights], Chicago, new DateTimeOffset(2027, 3, 17, 12, 0, 0, TimeSpan.Zero));
        Assert.True(week[Hour(DayOfWeek.Sunday, 12)]);
        Assert.False(week[Hour(DayOfWeek.Sunday, 11)]);
        Assert.True(week[Hour(DayOfWeek.Monday, 1)]);
        Assert.False(week[Hour(DayOfWeek.Monday, 2)]);

        // 00:00 to 06:00 that Sunday is only five hours long: 02:00 to 03:00 doesn't exist there.
        var night = ScheduleHours.Week([new ScheduleWindow(new HashSet<DayOfWeek> { DayOfWeek.Sunday }, 0, 6)], Chicago, new DateTimeOffset(2027, 3, 17, 12, 0, 0, TimeSpan.Zero));
        Assert.Equal([6, 7, 8, 9, 10], Enumerable.Range(0, AccountRestrictions.HoursPerWeek).Where(hour => night[hour]));
    }

    [Fact]
    public void A_half_hour_time_zone_leaves_out_the_hours_it_only_partly_allows()
    {
        // India is UTC+5:30: 07:00 to 21:00 on Monday is 01:30 to 15:30 UTC, so only 02:00 to 15:00 UTC is allowed whole.
        var kolkata = TimeZoneInfo.FindSystemTimeZoneById("Asia/Kolkata");
        var week = ScheduleHours.Week([new ScheduleWindow(new HashSet<DayOfWeek> { DayOfWeek.Monday }, 7, 21)], kolkata, new DateTimeOffset(2027, 1, 14, 12, 0, 0, TimeSpan.Zero));
        Assert.Equal(Enumerable.Range(Hour(DayOfWeek.Monday, 2), 13), Enumerable.Range(0, AccountRestrictions.HoursPerWeek).Where(hour => week[hour]));
    }

    [Fact]
    public void An_extension_adds_the_hours_it_overlaps_this_week()
    {
        var week = ScheduleHours.Week([SchoolNights], TimeZoneInfo.Utc, new DateTimeOffset(2026, 12, 17, 20, 30, 0, TimeSpan.Zero));
        Assert.False(week[Hour(DayOfWeek.Thursday, 21)]);
        var extended = ScheduleHours.Extend(week, new DateTimeOffset(2026, 12, 17, 20, 30, 0, TimeSpan.Zero), new DateTimeOffset(2026, 12, 17, 20, 30, 0, TimeSpan.Zero), new DateTimeOffset(2026, 12, 17, 21, 30, 0, TimeSpan.Zero));
        Assert.True(extended[Hour(DayOfWeek.Thursday, 21)]);
        Assert.False(extended[Hour(DayOfWeek.Thursday, 22)]);
        Assert.Equal(week.Count(allowed => allowed) + 1, extended.Count(allowed => allowed));
    }

    [Fact]
    public void An_extension_past_Sunday_midnight_UTC_also_allows_the_first_hours_of_the_week()
    {
        // Saturday 22:30 to Sunday 01:30 UTC: logonHours repeats weekly, so Sunday's first hours (indexes 0 and 1) come next.
        var saturday = new DateTimeOffset(2026, 12, 19, 22, 30, 0, TimeSpan.Zero);
        var none = new bool[AccountRestrictions.HoursPerWeek];
        var extended = ScheduleHours.Extend(none, saturday, saturday, saturday.AddHours(3));
        Assert.Equal([0, 1, Hour(DayOfWeek.Saturday, 22), Hour(DayOfWeek.Saturday, 23)], Enumerable.Range(0, AccountRestrictions.HoursPerWeek).Where(hour => extended[hour]));

        // Once the week has turned, the same extension still allows them, and Saturday's past hours are left out.
        var sunday = new DateTimeOffset(2026, 12, 20, 0, 30, 0, TimeSpan.Zero);
        var later = ScheduleHours.Extend(none, sunday, saturday, saturday.AddHours(3));
        Assert.Equal([0, 1], Enumerable.Range(0, AccountRestrictions.HoursPerWeek).Where(hour => later[hour]));
    }

    [Theory]
    [InlineData("Sun-Thu", "Sunday,Monday,Tuesday,Wednesday,Thursday")]
    [InlineData("fri, sat", "Friday,Saturday")]
    [InlineData("Fri-Mon", "Sunday,Monday,Friday,Saturday")]
    [InlineData("Mon-Fri,Sun", "Sunday,Monday,Tuesday,Wednesday,Thursday,Friday")]
    [InlineData("Funday", null)]
    [InlineData("Mon-", null)]
    [InlineData("", null)]
    public void Days_are_read_as_names_and_ranges(string text, string? expected)
    {
        var days = ScheduleHours.ParseDays(text);
        Assert.Equal(expected, days is null ? null : string.Join(',', days.Order()));
    }

    [Theory]
    [InlineData("07:00", 7)]
    [InlineData("24:00", 24)]
    [InlineData("07:30", null)]
    [InlineData("7:00", null)]
    [InlineData("25:00", null)]
    public void Hours_are_whole(string text, int? expected) => Assert.Equal(expected, ScheduleHours.ParseHour(text));
}
