using System.Globalization;
using System.Text;
using Ship.Channel;

namespace Ship.Portal.Queries;

/// <summary>
/// Query results as CSV (RFC 4180): every cell quoted, and cells that start like a spreadsheet formula (=, +, -, @, tab,
/// carriage return) prefixed with an apostrophe, so opening the file in Excel never runs something a directory value holds.
/// </summary>
internal static class QueryCsv
{
    private static readonly char[] FormulaStarts = ['=', '+', '-', '@', '\t', '\r'];

    public static string Write(AdminQueryResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var text = new StringBuilder();
        Line(text, ["Name", "Type", "Username", "Details", "Location", "Distinguished name", "Enabled", "Protected", .. result.Columns.Select(column => column.Label)]);
        foreach (var row in result.Rows)
        {
            var item = row.Item;
            Line(text,
            [
                item.Name, Kind(item.Kind), item.SamAccountName, item.Detail, item.Location, item.DistinguishedName,
                item.Enabled is { } enabled ? (enabled ? "Yes" : "No") : null, item.IsProtected ? "Yes" : "No",
                .. result.Columns.Select((column, index) => index < row.Cells.Count ? Cell(column, row.Cells[index]) : null),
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
