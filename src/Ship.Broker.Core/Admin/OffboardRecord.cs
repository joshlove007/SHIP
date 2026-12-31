using System.Globalization;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The groups an offboarding removed, kept on the account in <c>adminDescription</c> (which users can't write):
/// <c>SHIP-groups:512,1105,5f0c...</c>. A group of the account's own domain is its RID; any other is its objectGUID.
/// </summary>
public static class OffboardRecord
{
    public const string Attribute = "adminDescription";

    private const string Prefix = "SHIP-groups:";

    /// <summary>The most characters Active Directory takes in <see cref="Attribute"/>.</summary>
    public const int MaxLength = 1024;

    public static string Entry(string userSid, Guid group, string? groupSid)
    {
        ArgumentNullException.ThrowIfNull(userSid);
        var domain = userSid[..(userSid.LastIndexOf('-') + 1)];
        return groupSid is not null && groupSid.StartsWith(domain, StringComparison.OrdinalIgnoreCase) &&
               uint.TryParse(groupSid.AsSpan(domain.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var rid)
            ? rid.ToString(CultureInfo.InvariantCulture)
            : group.ToString("N");
    }

    /// <summary>The group an entry names, as the console names targets, or null when it isn't one SHIP writes.</summary>
    public static AdminTarget? Target(string userSid, string entry)
    {
        ArgumentNullException.ThrowIfNull(userSid);
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.Length == 32 && Guid.TryParseExact(entry, "N", out var id))
        {
            return AdminTarget.FromGuid(id);
        }

        return uint.TryParse(entry, NumberStyles.None, CultureInfo.InvariantCulture, out var rid)
            ? AdminTarget.Parse(userSid[..(userSid.LastIndexOf('-') + 1)] + rid.ToString(CultureInfo.InvariantCulture))
            : null;
    }

    /// <summary>The recorded entries; empty without a value, and null when the attribute holds something else.</summary>
    public static IReadOnlyList<string>? Parse(string? value) =>
        string.IsNullOrEmpty(value) ? []
        : value.StartsWith(Prefix, StringComparison.Ordinal) ? value[Prefix.Length..].Split(',', StringSplitOptions.RemoveEmptyEntries)
        : null;

    public static string Format(IEnumerable<string> entries) => Prefix + string.Join(',', entries);
}
