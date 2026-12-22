namespace Ship.Portal.Hosting;

/// <summary>
/// Says at startup which time zone the portal shows dates and times in: the container's <c>TZ</c>, or UTC. A <c>TZ</c> that
/// names a zone the container doesn't have leaves everything in UTC, so that gets a warning instead.
/// </summary>
internal static partial class ContainerTimeZone
{
    public static void Report(ILogger logger, string? tz)
    {
        if (Unknown(tz) is { } unknown)
        {
            LogUnknown(logger, unknown);
        }
        else
        {
            LogZone(logger, TimeZoneInfo.Local.Id);
        }
    }

    /// <summary>The <c>TZ</c> value when it names no time zone here; null when it's unset or found.</summary>
    internal static string? Unknown(string? tz)
    {
        if (string.IsNullOrWhiteSpace(tz))
        {
            return null;
        }

        // ":America/Chicago" means the same as "America/Chicago", and a full path names the zone file itself.
        var name = tz.StartsWith(':') ? tz[1..] : tz;
        var found = Path.IsPathRooted(name) ? File.Exists(name) : name.Length > 0 && TimeZoneInfo.TryFindSystemTimeZoneById(name, out _);
        return found ? null : tz;
    }

    [LoggerMessage(EventId = 3050, Level = LogLevel.Information, Message = "Dates and times are shown in the {TimeZone} time zone (set TZ on the container to change it).")]
    private static partial void LogZone(ILogger logger, string timeZone);

    [LoggerMessage(EventId = 3051, Level = LogLevel.Warning, Message = "TZ is set to {Value}, but this container has no time zone by that name, so dates and times are shown in UTC.")]
    private static partial void LogUnknown(ILogger logger, string value);
}
