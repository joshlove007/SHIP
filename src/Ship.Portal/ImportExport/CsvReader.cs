using System.Text;

namespace Ship.Portal.ImportExport;

/// <summary>A CSV file read for an import: its header, its records with the line each starts on, or why it can't be read.</summary>
public sealed record CsvFile(IReadOnlyList<string> Header, IReadOnlyList<CsvRecord> Records, char Delimiter, string? Problem = null)
{
    public static CsvFile Failed(string problem) => new([], [], ',', problem);
}

/// <param name="Line">The line of the file the record starts on (the header is line 1), which names the row in the preview and results.</param>
public sealed record CsvRecord(int Line, IReadOnlyList<string> Cells);

/// <summary>
/// Reads CSV the way spreadsheets write it (RFC 4180 and Excel): a byte order mark is dropped, the delimiter is a comma,
/// semicolon or tab (whichever the header line has most of, outside quotes), fields may be quoted, quotes inside are
/// doubled, and quoted fields may hold delimiters and line breaks. Records that are entirely empty are skipped. A quote that
/// never closes, a header with an empty or repeated name, or a record with more cells than the header is a problem, never
/// guessed around.
/// </summary>
public static class CsvReader
{
    public const int MaxColumns = 60;
    public const int MaxCellLength = 2048;

    private static readonly char[] Delimiters = [',', ';', '\t'];

    public static CsvFile Read(string text, int maxRecords)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length > 0 && text[0] == '\uFEFF')
        {
            text = text[1..];
        }

        var delimiter = Detect(text);
        var records = new List<CsvRecord>();
        var cells = new List<string>();
        var cell = new StringBuilder();
        var line = 1;
        var recordLine = 1;
        var quoted = false;
        var wasQuoted = false;
        var i = 0;
        while (i < text.Length)
        {
            var c = text[i];
            if (quoted)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        cell.Append('"');
                        if (cell.Length > MaxCellLength)
                        {
                            return CsvFile.Failed($"Line {recordLine}: a value is longer than {MaxCellLength} characters.");
                        }

                        i += 2;
                        continue;
                    }

                    quoted = false;
                    i++;
                    continue;
                }

                // A line break inside quotes still counts as a line: LF, CRLF (once), or a lone CR.
                if (c == '\n' || (c == '\r' && (i + 1 >= text.Length || text[i + 1] != '\n')))
                {
                    line++;
                }

                cell.Append(c);
                if (cell.Length > MaxCellLength)
                {
                    return CsvFile.Failed($"Line {recordLine}: a value is longer than {MaxCellLength} characters.");
                }

                i++;
                continue;
            }

            if (c == '"' && cell.Length == 0 && !wasQuoted)
            {
                quoted = wasQuoted = true;
                i++;
                continue;
            }

            if (c == delimiter)
            {
                cells.Add(cell.ToString());
                cell.Clear();
                wasQuoted = false;
                i++;
                continue;
            }

            if (c is '\r' or '\n')
            {
                cells.Add(cell.ToString());
                cell.Clear();
                wasQuoted = false;
                if (Finish(records, cells, recordLine, maxRecords) is { } full)
                {
                    return full;
                }

                cells = [];
                i += c == '\r' && i + 1 < text.Length && text[i + 1] == '\n' ? 2 : 1;
                line++;
                recordLine = line;
                continue;
            }

            if (wasQuoted)
            {
                return CsvFile.Failed($"Line {line}: there's text after a closing quote. Put the whole value in quotes, and double any quotes inside it.");
            }

            cell.Append(c);
            if (cell.Length > MaxCellLength)
            {
                return CsvFile.Failed($"Line {line}: a value is longer than {MaxCellLength} characters.");
            }

            i++;
        }

        if (quoted)
        {
            return CsvFile.Failed($"Line {recordLine}: a quote is never closed, so the rest of the file can't be read.");
        }

        if (cell.Length > 0 || cells.Count > 0 || wasQuoted)
        {
            cells.Add(cell.ToString());
            if (Finish(records, cells, recordLine, maxRecords) is { } full)
            {
                return full;
            }
        }

        if (records.Count == 0)
        {
            return CsvFile.Failed("The file is empty.");
        }

        var header = records[0].Cells.Select(name => name.Trim()).ToList();
        if (header.Count > MaxColumns)
        {
            return CsvFile.Failed($"The file has more than {MaxColumns} columns.");
        }

        if (header.FindIndex(string.IsNullOrEmpty) is var blank and >= 0)
        {
            return CsvFile.Failed($"Column {blank + 1} has no name in the first line. Every column needs a heading.");
        }

        if (header.GroupBy(name => name, StringComparer.OrdinalIgnoreCase).FirstOrDefault(group => group.Count() > 1) is { } repeated)
        {
            return CsvFile.Failed($"The heading {repeated.Key} is used twice. Each column needs its own.");
        }

        var data = records.Skip(1).ToList();
        if (data.FirstOrDefault(record => record.Cells.Count > header.Count) is { } wide)
        {
            return CsvFile.Failed($"Line {wide.Line} has more values than there are headings. Check its quotes and delimiters.");
        }

        // A short record (Excel leaves trailing empty cells out) gets empty cells.
        return new CsvFile(header, [.. data.Select(record => record.Cells.Count == header.Count ? record : record with { Cells = [.. record.Cells, .. Enumerable.Repeat(string.Empty, header.Count - record.Cells.Count)] })], delimiter);
    }

    // Records that are entirely empty are skipped. One more than the most allowed (plus the header) means too many.
    private static CsvFile? Finish(List<CsvRecord> records, List<string> cells, int line, int maxRecords)
    {
        if (cells.All(string.IsNullOrWhiteSpace))
        {
            return null;
        }

        records.Add(new CsvRecord(line, [.. cells]));
        return records.Count > (long)maxRecords + 1 ? CsvFile.Failed($"The file has more than {maxRecords} rows. Split it into smaller files.") : null;
    }

    /// <summary>The delimiter the header line uses most, outside quotes; a comma when it has none.</summary>
    private static char Detect(string text)
    {
        var counts = new int[Delimiters.Length];
        var quoted = false;
        foreach (var c in text)
        {
            if (c == '"')
            {
                quoted = !quoted;
            }
            else if (!quoted && c is '\r' or '\n')
            {
                break;
            }
            else if (!quoted && Array.IndexOf(Delimiters, c) is var index and >= 0)
            {
                counts[index]++;
            }
        }

        var best = 0;
        for (var i = 1; i < counts.Length; i++)
        {
            if (counts[i] > counts[best])
            {
                best = i;
            }
        }

        return Delimiters[best];
    }
}
