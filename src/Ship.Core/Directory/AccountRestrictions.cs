using System.Text.RegularExpressions;

namespace Ship.Core.Directory;

/// <summary>
/// The account restrictions on ADUC's Account tab, shared by the broker (which checks them) and the portal (which edits them):
/// "Log on to" workstations (userWorkstations), logon hours (logonHours) and the account's expiry (accountExpires).
/// </summary>
public static partial class AccountRestrictions
{
    /// <summary>Hours in a week, one bit each in logonHours.</summary>
    public const int HoursPerWeek = 7 * 24;

    /// <summary>The bytes logonHours holds.</summary>
    public const int LogonHoursBytes = HoursPerWeek / 8;

    /// <summary>The most computers the portal and broker accept in "Log on to".</summary>
    public const int MaxWorkstations = 64;

    /// <summary>The longest userWorkstations value Active Directory takes.</summary>
    public const int MaxWorkstationsLength = 1024;

    /// <summary>accountExpires values that mean "never".</summary>
    public const long NeverExpires = long.MaxValue;

    private static readonly long EarliestExpiry = new DateTime(1980, 1, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
    private static readonly long LatestExpiry = new DateTime(9999, 12, 31, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();

    /// <summary>A NetBIOS computer name: 1 to 15 characters, letters, digits and the punctuation Windows allows, not starting with a period.</summary>
    public static bool IsWorkstationName(string? name) => name is not null && WorkstationName().IsMatch(name);

    /// <summary>The names in a comma-separated list as typed (spaces around names and empty entries ignored).</summary>
    public static IReadOnlyList<string> SplitWorkstations(string? text) =>
        [.. (text ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)];

    /// <summary>Why the list can't be stored as userWorkstations, or null when it can (an empty list means every computer).</summary>
    public static string? WorkstationsProblem(IReadOnlyList<string>? names)
    {
        if (names is null)
        {
            return "The list of computers is missing.";
        }

        if (names.FirstOrDefault(name => !IsWorkstationName(name)) is { } bad)
        {
            return $"\"{Shorten(bad)}\" isn't a computer name. Use NetBIOS names of up to 15 letters, digits and hyphens, separated by commas.";
        }

        if (names.GroupBy(name => name, StringComparer.OrdinalIgnoreCase).FirstOrDefault(group => group.Count() > 1) is { } twice)
        {
            return $"{twice.Key} is listed twice.";
        }

        if (names.Count > MaxWorkstations)
        {
            return $"List at most {MaxWorkstations} computers.";
        }

        return string.Join(',', names).Length > MaxWorkstationsLength
            ? $"The list is too long for Active Directory (at most {MaxWorkstationsLength} characters with the commas)."
            : null;

        static string Shorten(string text) => text.Length > 40 ? text[..40] + "…" : text;
    }

    /// <summary>A logonHours value as text: <see cref="LogonHoursBytes"/> bytes as hex digits.</summary>
    public static bool IsLogonHours(string? hex) => hex is { Length: LogonHoursBytes * 2 } && hex.All(Uri.IsHexDigit);

    /// <summary>A logonHours value in capitals, with every hour allowed written as not set (which is what both mean).</summary>
    public static string? NormalizeLogonHours(string? hex) =>
        hex?.ToUpperInvariant() is { } upper && !(upper.Length == LogonHoursBytes * 2 && upper.All(c => c == 'F')) ? upper : null;

    /// <summary>
    /// The hours of a logonHours value, indexed from Sunday 00:00 UTC (day * 24 + hour): bit 0 of byte 0 first. A value that
    /// isn't set allows every hour.
    /// </summary>
    public static bool[] Hours(string? hex)
    {
        var hours = new bool[HoursPerWeek];
        if (hex is null)
        {
            Array.Fill(hours, true);
            return hours;
        }

        if (!IsLogonHours(hex))
        {
            throw new ArgumentException("A logonHours value is 21 bytes as hex.", nameof(hex));
        }

        var bytes = Convert.FromHexString(hex);
        for (var hour = 0; hour < HoursPerWeek; hour++)
        {
            hours[hour] = (bytes[hour / 8] & (1 << (hour % 8))) != 0;
        }

        return hours;
    }

    /// <summary>The logonHours value for <paramref name="hours"/> (indexed from Sunday 00:00 UTC), or null when every hour is allowed.</summary>
    public static string? LogonHours(IReadOnlyList<bool> hours)
    {
        ArgumentNullException.ThrowIfNull(hours);
        if (hours.Count != HoursPerWeek)
        {
            throw new ArgumentException($"A week has {HoursPerWeek} hours.", nameof(hours));
        }

        if (hours.All(allowed => allowed))
        {
            return null;
        }

        var bytes = new byte[LogonHoursBytes];
        for (var hour = 0; hour < HoursPerWeek; hour++)
        {
            if (hours[hour])
            {
                bytes[hour / 8] |= (byte)(1 << (hour % 8));
            }
        }

        return Convert.ToHexString(bytes);
    }

    /// <summary>
    /// Moves the week by <paramref name="hours"/>: from UTC to a time zone <paramref name="hours"/> ahead of UTC, or back with a
    /// negative number. Index i of the result is index i - <paramref name="hours"/> of <paramref name="week"/>, wrapping around.
    /// </summary>
    public static bool[] Shift(IReadOnlyList<bool> week, int hours)
    {
        ArgumentNullException.ThrowIfNull(week);
        var shifted = new bool[week.Count];
        for (var i = 0; i < week.Count; i++)
        {
            shifted[i] = week[(((i - hours) % week.Count) + week.Count) % week.Count];
        }

        return shifted;
    }

    /// <summary>Whether an accountExpires value can be written: never (0 or <see cref="NeverExpires"/>), or a time from 1980 to 9999.</summary>
    public static bool IsAccountExpires(long value) => value is 0 or NeverExpires || (value >= EarliestExpiry && value <= LatestExpiry);

    /// <summary>When the account expires, or null when it never does.</summary>
    public static DateTimeOffset? Expires(long? value) =>
        value is { } fileTime && fileTime > 0 && fileTime != NeverExpires && fileTime <= LatestExpiry ? new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime)) : null;

    [GeneratedRegex(@"\A[A-Za-z0-9!@#$%^&'()\-_{}~][A-Za-z0-9!@#$%^&'().\-_{}~]{0,14}\z", RegexOptions.CultureInvariant)]
    private static partial Regex WorkstationName();
}
