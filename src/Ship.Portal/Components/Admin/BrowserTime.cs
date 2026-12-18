using Microsoft.JSInterop;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// The admin's time zone as their browser reports it, for showing logon hours (kept in UTC) and account expiry (the end of a
/// local day) the way the admin reads them. Until the page is interactive it's UTC, and the page says so.
/// </summary>
public sealed record BrowserTime(string Name, int OffsetMinutes, bool Known)
{
    private const long UnixEpochFileTime = 116_444_736_000_000_000;

    public static BrowserTime Utc { get; } = new("UTC", 0, false);

    /// <summary>Asks the browser; UTC when it can't say.</summary>
    public static async Task<BrowserTime> ReadAsync(IJSRuntime js)
    {
        ArgumentNullException.ThrowIfNull(js);
        try
        {
            var zone = await js.InvokeAsync<Zone>("ship.timeZone");
            return new BrowserTime(string.IsNullOrWhiteSpace(zone.Name) ? OffsetText(zone.Offset) : zone.Name, Math.Clamp(zone.Offset, -14 * 60, 14 * 60), true);
        }
        catch (Exception ex) when (ex is JSException or InvalidOperationException or TaskCanceledException)
        {
            return Utc;
        }
    }

    /// <summary>Whole hours ahead of UTC, which is what the hour grid moves by (rounded toward UTC).</summary>
    public int GridShift => OffsetMinutes / 60;

    /// <summary>"UTC-6", "UTC+5:30" or "UTC".</summary>
    public string Offset => OffsetText(OffsetMinutes);

    public static long FileTime(long unixMilliseconds) => (unixMilliseconds * 10_000) + UnixEpochFileTime;

    public static long UnixMilliseconds(long fileTime) => (fileTime - UnixEpochFileTime) / 10_000;

    /// <summary>The local date and time of a moment, as the browser sees it; null when it can't say.</summary>
    public static async Task<DateTime?> LocalAsync(IJSRuntime js, long unixMilliseconds)
    {
        ArgumentNullException.ThrowIfNull(js);
        try
        {
            var parts = await js.InvokeAsync<int[]>("ship.localParts", unixMilliseconds);
            return parts is [var year, var month, var day, var hour, var minute] ? new DateTime(year, month, day, hour, minute, 0, DateTimeKind.Unspecified) : null;
        }
        catch (Exception ex) when (ex is JSException or InvalidOperationException or TaskCanceledException or ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>The moment the local day <paramref name="date"/> ends (the next local midnight), as the browser sees it.</summary>
    public static async Task<long?> EndOfDayAsync(IJSRuntime js, DateTime date)
    {
        ArgumentNullException.ThrowIfNull(js);
        try
        {
            return await js.InvokeAsync<long>("ship.endOfLocalDay", date.Year, date.Month, date.Day);
        }
        catch (Exception ex) when (ex is JSException or InvalidOperationException or TaskCanceledException)
        {
            return null;
        }
    }

    private static string OffsetText(int minutes)
    {
        if (minutes == 0)
        {
            return "UTC";
        }

        var sign = minutes < 0 ? "-" : "+";
        var size = Math.Abs(minutes);
        return size % 60 == 0 ? $"UTC{sign}{size / 60}" : $"UTC{sign}{size / 60}:{size % 60:D2}";
    }

    private sealed record Zone(string? Name, int Offset);
}
