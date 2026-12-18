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

    /// <summary>The values of a multi-valued attribute, a few of them.</summary>
    public static string? ListCell(AdminEntry entry, string attribute)
    {
        var values = entry.Texts(attribute);
        return values.Count switch
        {
            0 => null,
            <= 5 => string.Join(", ", values),
            _ => $"{string.Join(", ", values.Take(5))} and {values.Count - 5} more",
        };
    }

    public static string Flag(long flag) => $"(userAccountControl:{BitAnd}:={flag.ToString(CultureInfo.InvariantCulture)})";
}
