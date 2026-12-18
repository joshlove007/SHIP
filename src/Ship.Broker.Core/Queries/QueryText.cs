using System.Globalization;
using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.Queries;

/// <summary>Values as LDAP filters compare them, and as query results show them.</summary>
internal static class QueryText
{
    public const string BitAnd = "1.2.840.113556.1.4.803";
    public const string InChain = "1.2.840.113556.1.4.1941";

    public static string FileTime(DateTimeOffset time) => time.UtcDateTime.ToFileTimeUtc().ToString(CultureInfo.InvariantCulture);

    public static string GeneralizedTime(DateTimeOffset time) => time.UtcDateTime.ToString("yyyyMMddHHmmss'.0Z'", CultureInfo.InvariantCulture);

    /// <summary>A point in time as results carry it (ISO 8601, UTC).</summary>
    public static string? Date(DateTimeOffset? time) => time?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    public static string? FileTimeCell(AdminEntry entry, string attribute) => Date(AdminObjectText.FileTime(entry.Number(attribute)));

    public static string? GeneralizedCell(AdminEntry entry, string attribute) => Date(AdminObjectText.GeneralizedTime(entry.Text(attribute)));

    /// <summary>
    /// The values of a multi-valued attribute, a few of them. When the directory sent only part of them (a long attribute
    /// comes in ranges a query doesn't follow), the count says "at least", or "and more" when it can't say how many.
    /// </summary>
    public static string? ListCell(AdminEntry entry, string attribute)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var values = entry.Texts(attribute);
        var partial = entry.IsTruncated(attribute);
        return (values.Count, partial) switch
        {
            (0, false) => null,
            (0, true) => "Values SHIP didn't read",
            (<= 5, false) => string.Join(", ", values),
            (<= 5, true) => $"{string.Join(", ", values)} and more",
            (_, false) => $"{string.Join(", ", values.Take(5))} and {values.Count - 5} more",
            _ => $"{string.Join(", ", values.Take(5))} and at least {values.Count - 5} more",
        };
    }

    public static string Flag(long flag) => $"(userAccountControl:{BitAnd}:={flag.ToString(CultureInfo.InvariantCulture)})";
}
