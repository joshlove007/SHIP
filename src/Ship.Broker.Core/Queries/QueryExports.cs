using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// Exports being downloaded. A query's results can be far larger than one channel message (16 MiB), so an export is run
/// once and sent in parts of at most <see cref="MaxPartChars"/> characters of text; the rest waits here, for the admin who
/// started it only, until it's fetched or <see cref="Lifetime"/> passes. At most <see cref="MaxOpen"/> wait at once; a new
/// one ends the oldest.
/// </summary>
internal sealed class QueryExports(TimeProvider timeProvider, int maxPartChars = QueryExports.MaxPartChars)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    /// <summary>Text per part. JSON escaping makes a character at most 6 bytes, so a part stays well under 16 MiB.</summary>
    public const int MaxPartChars = 1_000_000;

    public const int MaxOpen = 20;

    // What a row costs beyond its text: property names, quotes, flags.
    private const int RowOverhead = 200;

    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, Open> _open = [];

    /// <summary>The first part of <paramref name="result"/>, keeping the rest for <paramref name="adminSid"/> when there's more.</summary>
    public AdminQueryExportPage Start(string adminSid, AdminQueryResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var (rows, next) = Take(result.Rows, 0);
        if (next >= result.Rows.Count)
        {
            return Page(result, rows, null);
        }

        var id = Guid.NewGuid();
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            RemoveExpired(now);
            foreach (var oldest in _open.OrderBy(pair => pair.Value.Expires).Take(Math.Max(0, _open.Count - (MaxOpen - 1))).Select(pair => pair.Key).ToList())
            {
                _open.Remove(oldest);
            }

            _open[id] = new Open(adminSid, result, now + Lifetime) { Offset = next };
        }

        return Page(result, rows, id);
    }

    /// <summary>The next part of the admin's export, or null when it's gone (finished, expired or someone else's).</summary>
    public AdminQueryExportPage? Next(string adminSid, Guid id)
    {
        lock (_gate)
        {
            RemoveExpired(timeProvider.GetUtcNow());
            if (!_open.TryGetValue(id, out var open) || !string.Equals(open.AdminSid, adminSid, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            var (rows, next) = Take(open.Result.Rows, open.Offset);
            open.Offset = next;
            var done = next >= open.Result.Rows.Count;
            if (done)
            {
                _open.Remove(id);
            }

            return Page(open.Result, rows, done ? null : id);
        }
    }

    private (List<AdminQueryRow> Rows, int Next) Take(IReadOnlyList<AdminQueryRow> rows, int from)
    {
        var taken = new List<AdminQueryRow>();
        var chars = 0L;
        var index = from;
        for (; index < rows.Count; index++)
        {
            var size = Size(rows[index]);
            if (taken.Count > 0 && chars + size > maxPartChars)
            {
                break;
            }

            taken.Add(rows[index]);
            chars += size;
        }

        return (taken, index);
    }

    private static long Size(AdminQueryRow row)
    {
        var item = row.Item;
        return RowOverhead + Length(item.Name) + Length(item.DistinguishedName) + Length(item.Location) + Length(item.SamAccountName) +
               Length(item.Description) + Length(item.Detail) + row.Cells.Sum(cell => (long)Length(cell) + 4);
    }

    private static int Length(string? text) => text?.Length ?? 0;

    private static AdminQueryExportPage Page(AdminQueryResult result, List<AdminQueryRow> rows, Guid? next) =>
        new(result.Title, result.Columns, rows, result.Total, result.Truncated, next, result.Unreadable);

    private void RemoveExpired(DateTimeOffset now)
    {
        foreach (var expired in _open.Where(pair => pair.Value.Expires <= now).Select(pair => pair.Key).ToList())
        {
            _open.Remove(expired);
        }
    }

    private sealed class Open(string adminSid, AdminQueryResult result, DateTimeOffset expires)
    {
        public string AdminSid => adminSid;

        public AdminQueryResult Result => result;

        public DateTimeOffset Expires => expires;

        public int Offset { get; set; }
    }
}
