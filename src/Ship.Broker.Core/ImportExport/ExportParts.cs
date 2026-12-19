using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// Exports being downloaded. An export can be far larger than one channel message (16 MiB), so it's read once and sent in
/// parts of at most <see cref="MaxPartChars"/> characters; the rest waits here, for the admin who started it only, until
/// it's fetched or <see cref="Lifetime"/> passes. At most <see cref="MaxOpen"/> wait at once; a new one ends the oldest. An
/// object too large for one part on its own loses values until it fits (<see cref="Fit"/>), so every part fits a message.
/// </summary>
internal sealed class ExportParts(TimeProvider timeProvider, int maxPartChars = ExportParts.MaxPartChars)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    /// <summary>Text per part. JSON escaping makes a character at most 6 bytes, so a part stays well under 16 MiB.</summary>
    public const int MaxPartChars = 1_000_000;

    public const int MaxOpen = 20;

    // What a row and a value cost beyond their text: property names, quotes, the GUID.
    private const int RowOverhead = 120;
    private const int ValueOverhead = 8;

    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, Open> _open = [];

    /// <summary>The first part of an export, keeping the rest for <paramref name="adminSid"/> when there's more.</summary>
    public AdminExportPage Start(string adminSid, AdminExportPage whole)
    {
        ArgumentNullException.ThrowIfNull(whole);
        var fitted = whole.Rows.Select(row => Fit(row, maxPartChars)).ToList();
        whole = whole with { Rows = fitted, Partial = whole.Partial || !fitted.SequenceEqual(whole.Rows, ReferenceEqualityComparer.Instance) };
        var (rows, next) = Take(whole.Rows, 0);
        if (next >= whole.Rows.Count)
        {
            return whole with { Rows = rows, Next = null };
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

            _open[id] = new Open(adminSid, whole, now + Lifetime) { Offset = next };
        }

        return whole with { Rows = rows, Next = id };
    }

    /// <summary>The next part of the admin's export, or null when it's gone (finished, expired or someone else's).</summary>
    public AdminExportPage? Next(string adminSid, Guid id)
    {
        lock (_gate)
        {
            RemoveExpired(timeProvider.GetUtcNow());
            if (!_open.TryGetValue(id, out var open) || !string.Equals(open.AdminSid, adminSid, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            var (rows, next) = Take(open.Whole.Rows, open.Offset);
            open.Offset = next;
            var done = next >= open.Whole.Rows.Count;
            if (done)
            {
                _open.Remove(id);
            }

            return open.Whole with { Rows = rows, Next = done ? null : id };
        }
    }

    private (List<AdminExportRow> Rows, int Next) Take(IReadOnlyList<AdminExportRow> rows, int from)
    {
        var taken = new List<AdminExportRow>();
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

    /// <summary>
    /// The row as it fits one part: while it's larger than <paramref name="maxChars"/>, the last value of its largest attribute
    /// is left out (its text and its bytes together) and that attribute is marked <see cref="AdminExportValues.Partial"/>.
    /// The row itself when it already fits.
    /// </summary>
    internal static AdminExportRow Fit(AdminExportRow row, long maxChars)
    {
        ArgumentNullException.ThrowIfNull(row);
        var size = Size(row);
        if (size <= maxChars)
        {
            return row;
        }

        var texts = row.Values.Select(values => values.Text.ToList()).ToList();
        var bytes = row.Values.Select(values => values.Base64?.ToList()).ToList();
        var sizes = row.Values.Select(Size).ToList();
        var cut = new bool[row.Values.Count];
        while (size > maxChars)
        {
            var largest = sizes.IndexOf(sizes.Max());
            if (texts[largest].Count == 0 && bytes[largest] is not { Count: > 0 })
            {
                break;
            }

            var before = sizes[largest];
            RemoveLast(texts[largest]);
            RemoveLast(bytes[largest]);
            cut[largest] = true;
            sizes[largest] = Size(new AdminExportValues(texts[largest], bytes[largest]));
            size -= before - sizes[largest];
        }

        return row with
        {
            Values = [.. row.Values.Select((values, index) => cut[index] ? new AdminExportValues(texts[index], bytes[index], Partial: true) : values)],
        };

        static void RemoveLast(List<string>? values)
        {
            if (values is { Count: > 0 })
            {
                values.RemoveAt(values.Count - 1);
            }
        }
    }

    private static long Size(AdminExportRow row) =>
        RowOverhead + (long)row.DistinguishedName.Length + row.Values.Sum(Size);

    private static long Size(AdminExportValues values) =>
        ValueOverhead +
        values.Text.Sum(text => (long)text.Length + ValueOverhead) +
        (values.Base64?.Sum(text => (long)text.Length + ValueOverhead) ?? 0);

    private void RemoveExpired(DateTimeOffset now)
    {
        foreach (var expired in _open.Where(pair => pair.Value.Expires <= now).Select(pair => pair.Key).ToList())
        {
            _open.Remove(expired);
        }
    }

    private sealed class Open(string adminSid, AdminExportPage whole, DateTimeOffset expires)
    {
        public string AdminSid => adminSid;

        public AdminExportPage Whole => whole;

        public DateTimeOffset Expires => expires;

        public int Offset { get; set; }
    }
}
