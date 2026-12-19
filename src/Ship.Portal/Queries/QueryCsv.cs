using System.Globalization;
using System.Text;
using Ship.Channel;

namespace Ship.Portal.Queries;

/// <summary>
/// Query results as CSV (RFC 4180): every cell quoted, and cells that start like a spreadsheet formula (=, +, -, @, tab,
/// carriage return, line feed) prefixed with an apostrophe, so opening the file in Excel never runs something a directory value holds.
/// </summary>
internal static class QueryCsv
{
    private static readonly char[] FormulaStarts = ['=', '+', '-', '@', '\t', '\r', '\n'];

    /// <summary>The header line for a query with <paramref name="columns"/>.</summary>
    public static string Header(IReadOnlyList<AdminQueryColumn> columns)
    {
        ArgumentNullException.ThrowIfNull(columns);
        var text = new StringBuilder();
        Line(text, ["Name", "Type", "Username", "Details", "Location", "Distinguished name", "Enabled", "Protected", .. columns.Select(column => column.Label)]);
        return text.ToString();
    }

    /// <summary>One line per row, for the rows of one part of an export.</summary>
    public static string Lines(IReadOnlyList<AdminQueryColumn> columns, IEnumerable<AdminQueryRow> rows)
    {
        ArgumentNullException.ThrowIfNull(columns);
        ArgumentNullException.ThrowIfNull(rows);
        var text = new StringBuilder();
        foreach (var row in rows)
        {
            var item = row.Item;
            Line(text,
            [
                item.Name, Kind(item.Kind), item.SamAccountName, item.Detail, item.Location, item.DistinguishedName,
                item.Enabled is { } enabled ? (enabled ? "Yes" : "No") : null, item.IsProtected ? "Yes" : "No",
                .. columns.Select((column, index) => index < row.Cells.Count ? Cell(column, row.Cells[index]) : null),
            ]);
        }

        return text.ToString();
    }

    /// <summary>One cell, quoted, with a leading apostrophe when it would otherwise start a formula.</summary>
    public static string Escape(string? value)
    {
        value ??= string.Empty;
        if (value.Length > 0 && FormulaStarts.Contains(value[0]))
        {
            value = "'" + value;
        }

        return "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }

    private static void Line(StringBuilder text, IEnumerable<string?> cells) => text.AppendJoin(',', cells.Select(Escape)).Append("\r\n");

    private static string? Cell(AdminQueryColumn column, string? value) =>
        column.Type == AdminQueryColumnType.Date && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time)
            ? time.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture)
            : value;

    private static string Kind(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.User => "User",
        AdminObjectKind.Group => "Group",
        AdminObjectKind.Computer => "Computer",
        AdminObjectKind.Contact => "Contact",
        AdminObjectKind.ServiceAccount => "Service account",
        AdminObjectKind.OrganizationalUnit => "OU",
        AdminObjectKind.Container => "Container",
        AdminObjectKind.Domain => "Domain",
        _ => "Other",
    };
}
