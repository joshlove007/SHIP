using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using Ship.Broker.Core.History;

namespace Ship.Broker;

/// <summary>
/// SHIP's activity log: the broker's own events in the Application log, read by the broker (LocalSystem) when an admin asks
/// through the portal. Only the "SHIP Broker" source, and the query is built from typed values only (times, event IDs,
/// levels), so nothing the portal sends becomes part of it. Newest first, and never more than the core asks for.
/// </summary>
internal sealed class EventLogAuditReader : IAuditLogReader
{
    private const string LogName = "Application";

    public bool IsAvailable => true;

    public Task<AuditLogRead> ReadAsync(AuditLogQuery query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        return Task.Run(() =>
        {
            var records = new List<AuditLogRecord>();
            try
            {
                using var reader = new EventLogReader(new EventLogQuery(LogName, PathType.LogName, XPath(query)) { ReverseDirection = true });
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    using var record = reader.ReadEvent();
                    if (record is null)
                    {
                        return new AuditLogRead(records, false);
                    }

                    if (records.Count >= query.MaxRecords)
                    {
                        return new AuditLogRead(records, true);
                    }

                    if (ToRecord(record) is { } item)
                    {
                        records.Add(item);
                    }
                }
            }
            catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
            {
                throw new AuditLogException($"Reading the {LogName} log failed: {ex.Message}", ex);
            }
        }, cancellationToken);
    }

    /// <summary>The event log query: the broker's source, the event ID ranges, the levels, the newest record and the time range.</summary>
    internal static string XPath(AuditLogQuery query)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (query.Ranges.Count == 0)
        {
            throw new ArgumentException("At least one range of event IDs is needed.", nameof(query));
        }

        var ids = string.Join(" or ", query.Ranges.Select(range => string.Create(CultureInfo.InvariantCulture, $"(EventID >= {range.First} and EventID <= {range.Last})")));
        var levels = query.Levels is { Count: > 0 } wanted
            ? " and (" + string.Join(" or ", wanted.SelectMany(LevelsOf).Select(level => string.Create(CultureInfo.InvariantCulture, $"Level = {level}"))) + ")"
            : string.Empty;
        var through = query.MaxRecordId is { } newest ? string.Create(CultureInfo.InvariantCulture, $" and EventRecordID <= {newest}") : string.Empty;
        return $"*[System[Provider[@Name='{EventLogSource.Name}'] and ({ids}){levels}{through} and TimeCreated[@SystemTime >= '{Time(query.From)}' and @SystemTime < '{Time(query.To)}']]]";
    }

    private static AuditLogRecord? ToRecord(EventRecord record)
    {
        if (record.TimeCreated is not { } created)
        {
            return null;
        }

        // .NET writes each event as one insertion string: its whole text.
        var text = string.Join("\n", record.Properties.Select(property => property.Value as string).OfType<string>());
        var level = record.Level switch
        {
            1 or 2 => AuditLogLevel.Error,
            3 => AuditLogLevel.Warning,
            _ => AuditLogLevel.Information,
        };
        return new AuditLogRecord(record.RecordId ?? 0, new DateTimeOffset(created.ToUniversalTime(), TimeSpan.Zero), record.Id, level, text);
    }

    // Classic event sources write information as level 4 (0 on some systems), warnings as 3 and errors as 2.
    private static IEnumerable<int> LevelsOf(AuditLogLevel level) => level switch
    {
        AuditLogLevel.Error => [1, 2],
        AuditLogLevel.Warning => [3],
        _ => [0, 4],
    };

    private static string Time(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
}
