using System.Globalization;

namespace Ship.Broker.Core.Observability;

/// <summary>Which event IDs audit forwarding sends: a list of IDs and ranges (<c>7005</c>, <c>1000-1999</c>), or every one.</summary>
public sealed class AuditEventFilter
{
    public const int MaxEventId = 65535;

    private readonly (int From, int To)[] _ranges;
    private readonly bool _all;

    private AuditEventFilter((int From, int To)[] ranges, bool all)
    {
        _ranges = ranges;
        _all = all;
    }

    /// <summary>Forwards nothing (a list that can't be read).</summary>
    public static AuditEventFilter Nothing { get; } = new([], all: false);

    public bool Contains(int eventId) => eventId is > 0 and <= MaxEventId && (_all || _ranges.Any(range => eventId >= range.From && eventId <= range.To));

    /// <summary>
    /// The filter for a list of IDs and ranges, where an empty list means every event; null when an item isn't plain decimal
    /// (no signs, spaces inside or leading zeros) from 1 to 65535, or a range runs backwards.
    /// </summary>
    public static AuditEventFilter? Parse(IReadOnlyList<string?>? items)
    {
        if (items is null || items.Count == 0)
        {
            return new AuditEventFilter([], all: true);
        }

        var ranges = new List<(int, int)>(items.Count);
        foreach (var item in items)
        {
            var text = item?.Trim();
            if (string.IsNullOrEmpty(text))
            {
                return null;
            }

            var dash = text.IndexOf('-', StringComparison.Ordinal);
            var from = Id((dash < 0 ? text : text[..dash]).Trim());
            var to = dash < 0 ? from : Id(text[(dash + 1)..].Trim());
            if (from is null || to is null || to < from)
            {
                return null;
            }

            ranges.Add((from.Value, to.Value));
        }

        return new AuditEventFilter([.. ranges], all: false);
    }

    private static int? Id(string text) =>
        text.Length is > 0 and <= 5 && text.All(char.IsAsciiDigit) && text[0] != '0' &&
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var id) && id <= MaxEventId
            ? id
            : null;
}
