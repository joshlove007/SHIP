using System.Text;
using Ship.Channel;
using Ship.Portal.Queries;

namespace Ship.Portal.ImportExport;

/// <summary>
/// Exports as files. CSV (RFC 4180) with the distinguished name first, then one column per attribute: every cell quoted,
/// several values joined with "; ", and cells that start like a spreadsheet formula prefixed with an apostrophe
/// (<see cref="QueryCsv.Escape"/>). LDIF (RFC 2849): one content record per object, a value written as is only when it's a
/// SAFE-STRING, otherwise (non-ASCII, leading space, colon or less-than, trailing space, line breaks, binary) base64 after
/// "::"; long lines folded at 76 characters.
/// </summary>
internal static class ExportFiles
{
    public const string MultiValueSeparator = "; ";

    private const int LdifLineLength = 76;

    public static string CsvHeader(IReadOnlyList<string> attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        return CsvLine(["distinguishedName", .. attributes]);
    }

    public static string CsvRows(IEnumerable<AdminExportRow> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        var text = new StringBuilder();
        foreach (var row in rows)
        {
            text.Append(CsvLine([row.DistinguishedName, .. row.Values.Select(values => string.Join(MultiValueSeparator, values.Text))]));
        }

        return text.ToString();
    }

    public static string LdifHeader(string title, DateTimeOffset when, bool incomplete)
    {
        var text = new StringBuilder();
        text.Append("version: 1\n");
        text.Append("# ").Append(Comment(title)).Append(", exported by SHIP on ").Append(when.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture)).Append('\n');
        if (incomplete)
        {
            text.Append("# Incomplete: more objects matched than an export holds, some were left out, or some values were cut short.\n");
        }

        return text.Append('\n').ToString();
    }

    public static string LdifRecords(IReadOnlyList<string> attributes, IEnumerable<AdminExportRow> rows)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        ArgumentNullException.ThrowIfNull(rows);
        var text = new StringBuilder();
        foreach (var row in rows)
        {
            text.Append(LdifLine("dn", row.DistinguishedName));
            for (var i = 0; i < attributes.Count && i < row.Values.Count; i++)
            {
                var values = row.Values[i];
                if (values.Base64 is { } binary)
                {
                    foreach (var encoded in binary)
                    {
                        text.Append(Fold($"{attributes[i]}:: {encoded}"));
                    }

                    continue;
                }

                foreach (var value in values.Text)
                {
                    text.Append(LdifLine(attributes[i], value));
                }
            }

            text.Append('\n');
        }

        return text.ToString();
    }

    /// <summary>One attribute value as an LDIF line: as is when it's a SAFE-STRING, otherwise base64 of its UTF-8.</summary>
    public static string LdifLine(string attribute, string value)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        ArgumentNullException.ThrowIfNull(value);
        return IsSafeString(value) ? Fold($"{attribute}: {value}") : Fold($"{attribute}:: {Convert.ToBase64String(Encoding.UTF8.GetBytes(value))}");
    }

    /// <summary>
    /// RFC 2849's SAFE-STRING: ASCII without NUL, line feed or carriage return, not starting with a space, colon or
    /// less-than. A value ending in a space is base64 too, as the RFC advises, so it survives editors.
    /// </summary>
    public static bool IsSafeString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length == 0)
        {
            return true;
        }

        if (value[0] is ' ' or ':' or '<' || value[^1] == ' ')
        {
            return false;
        }

        return value.All(c => c < 128 && c is not ('\0' or '\n' or '\r'));
    }

    // Lines longer than 76 characters continue on the next line after one space, which a reader joins back.
    private static string Fold(string line)
    {
        if (line.Length <= LdifLineLength)
        {
            return line + "\n";
        }

        var text = new StringBuilder(line[..LdifLineLength]).Append('\n');
        for (var at = LdifLineLength; at < line.Length; at += LdifLineLength - 1)
        {
            text.Append(' ').Append(line, at, Math.Min(LdifLineLength - 1, line.Length - at)).Append('\n');
        }

        return text.ToString();
    }

    private static string Comment(string text) => new([.. text.Where(c => c < 128 && !char.IsControl(c))]);

    private static string CsvLine(IEnumerable<string?> cells) => string.Join(',', cells.Select(QueryCsv.Escape)) + "\r\n";
}
