using System.Globalization;
using System.Text;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.History;

/// <summary>
/// Searching SHIP's own events: checks the filters, asks the log for the time range, event IDs and outcome (typed values
/// only, newest first, at most <see cref="HistoryPolicy.MaxEventsScanned"/>), then filters by who, which object and words, and
/// pages what's left. Counts are made after filtering. At most <see cref="MaxConcurrentReads"/> searches read the log at once.
/// </summary>
public sealed class ActivityLog(IAuditLogReader reader, TimeProvider timeProvider) : IDisposable
{
    public const int MaxConcurrentReads = 2;

    /// <summary>The highest page asked for; deeper pages need narrower filters.</summary>
    public const int MaxPage = 10_000;

    /// <summary>How long a search waits for another to finish before it says the broker is busy.</summary>
    private static readonly TimeSpan BusyWait = TimeSpan.FromSeconds(5);

    private readonly SemaphoreSlim _reads = new(MaxConcurrentReads, MaxConcurrentReads);

    /// <summary>A checked search. <see cref="Target"/> is the object read as the admin; <see cref="Description"/> is for the audit event.</summary>
    public sealed record Filter(
        DateTimeOffset From,
        DateTimeOffset To,
        IReadOnlyList<(int First, int Last)> Ranges,
        AuditLogLevel? Level,
        string? Actor,
        string? Text,
        string Description)
    {
        public AdminObjectState? Target { get; init; }

        /// <summary>The newest record to include: the one an earlier page of the same search read last, so pages hold the same events.</summary>
        public long? Through { get; init; }
    }

    /// <param name="Through">The newest record this search read (or the one it was limited to), for the following pages.</param>
    public sealed record Found(IReadOnlyList<AdminActivityEvent> Matches, bool Truncated, long? Through);

    /// <summary>The filters as the broker uses them, or why they can't be used (for the admin).</summary>
    public (Filter? Filter, string? Problem) Check(AdminActivityRequest input, HistoryPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(policy);
        var now = timeProvider.GetUtcNow();
        var earliest = now.AddDays(-policy.ActivityDays);
        var tooOld = $"SHIP looks back at most {policy.ActivityDays} days. Choose a later start.";
        // Before any arithmetic on them: a time from the request may be anything DateTimeOffset holds. A later page of a search
        // (with Through) repeats the start its first page used, which may since have slipped past what SHIP looks back at:
        // it starts there instead.
        if ((input.To is { } requestedEnd && requestedEnd < earliest) || (input.From is { } requestedStart && requestedStart < earliest && input.Through is null))
        {
            return (null, tooOld);
        }

        // Up to a minute ahead, so an event written as the request arrives (or by a DC whose clock is a little ahead) counts.
        var latest = now.AddMinutes(1);
        var to = input.To is { } end && end < latest ? end : latest;
        // An object's activity goes back as far as SHIP looks; a search of everything covers a week unless asked for more.
        var from = input.From is { } start ? Later(start, earliest) : Later(to.AddDays(input.Target is null ? -AdminActivityRequest.DefaultDays : -policy.ActivityDays), earliest);
        if (from >= to)
        {
            return (null, "The start has to be before the end.");
        }

        var feature = input.Feature;
        IReadOnlyList<(int First, int Last)> ranges = [(AdminActivityFeatures.FirstEventId, AdminActivityFeatures.LastEventId)];
        if (feature is not null)
        {
            if (AdminActivityFeatures.Find(feature) is not { } known)
            {
                return (null, "That isn't a part of SHIP the activity log knows.");
            }

            ranges = [.. known.Ranges.Select(range => (range.First, range.Last))];
        }

        if (input.FirstEventId is not null || input.LastEventId is not null)
        {
            if (input.FirstEventId is not { } first || input.LastEventId is not { } last || first > last ||
                first < AdminActivityFeatures.FirstEventId || last > AdminActivityFeatures.LastEventId)
            {
                return (null, $"Event IDs go from {AdminActivityFeatures.FirstEventId} to {AdminActivityFeatures.LastEventId}, lowest first.");
            }

            ranges = [.. ranges.Select(range => (Math.Max(range.First, first), Math.Min(range.Last, last))).Where(range => range.Item1 <= range.Item2)];
            if (ranges.Count == 0)
            {
                return (null, "None of those event IDs belong to that part of SHIP.");
            }
        }

        if (Words(input.Actor) is not { } actor || Words(input.Text) is not { } text)
        {
            return (null, $"Names and words to look for are at most {AdminActivityRequest.MaxTextLength} characters, on one line.");
        }

        var level = input.Outcome switch
        {
            null => (AuditLogLevel?)null,
            AdminActivityOutcome.Succeeded => AuditLogLevel.Information,
            AdminActivityOutcome.Refused => AuditLogLevel.Warning,
            AdminActivityOutcome.Failed => AuditLogLevel.Error,
            _ => throw new ArgumentOutOfRangeException(nameof(input), "Unknown outcome."),
        };

        var description = new StringBuilder(string.Create(CultureInfo.InvariantCulture, $"{from:u} to {to:u}"));
        if (feature is not null)
        {
            description.Append(CultureInfo.InvariantCulture, $", {feature}");
        }

        if (input.FirstEventId is { } low)
        {
            description.Append(CultureInfo.InvariantCulture, $", events {low} to {input.LastEventId}");
        }

        if (input.Outcome is { } outcome)
        {
            description.Append(CultureInfo.InvariantCulture, $", {outcome.ToString().ToLowerInvariant()}");
        }

        if (actor.Length > 0)
        {
            description.Append(CultureInfo.InvariantCulture, $", by \"{actor}\"");
        }

        if (text.Length > 0)
        {
            description.Append(CultureInfo.InvariantCulture, $", containing \"{text}\"");
        }

        return (new Filter(from, to, ranges, level, actor.Length == 0 ? null : actor, text.Length == 0 ? null : text, description.ToString())
        {
            Through = input.Through,
        }, null);
    }

    /// <summary>
    /// Every event matching <paramref name="filter"/> among the newest <paramref name="maxScanned"/> the log has for its time
    /// range, IDs and outcome; null when other searches keep the log busy. Throws <see cref="AuditLogException"/>.
    /// </summary>
    public async Task<Found?> SearchAsync(Filter filter, int maxScanned, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(filter);
        if (!await _reads.WaitAsync(BusyWait, cancellationToken))
        {
            return null;
        }

        AuditLogRead read;
        try
        {
            read = await reader.ReadAsync(
                new AuditLogQuery(filter.From, filter.To, filter.Ranges, filter.Level is { } level ? [level] : null, maxScanned, filter.Through), cancellationToken);
        }
        finally
        {
            _reads.Release();
        }

        var guid = filter.Target?.Id.ToString("D");
        var sid = filter.Target?.Details.Sid;
        var matches = read.Records
            .Where(record => record.Time >= filter.From && record.Time < filter.To && filter.Ranges.Any(range => record.EventId >= range.First && record.EventId <= range.Last) &&
                (filter.Level is not { } wanted || record.Level == wanted) && (filter.Through is not { } through || record.RecordId <= through))
            .DistinctBy(record => record.RecordId)
            .Select(record => (Record: record, Fields: AuditRecordText.Parse(record.Text)))
            .Where(item => Matches(item.Fields, filter, guid, sid))
            .Select(item => ToEvent(item.Record, item.Fields))
            .ToList();
        var newest = read.Records.Count > 0 ? read.Records.Max(record => record.RecordId) : filter.Through;
        return new Found(matches, read.More, filter.Through is { } limit && newest > limit ? limit : newest);
    }

    public static AdminActivityEvent ToEvent(AuditLogRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return ToEvent(record, AuditRecordText.Parse(record.Text));
    }

    private static AdminActivityEvent ToEvent(AuditLogRecord record, AuditRecordFields fields) =>
        new(
            record.RecordId,
            record.Time,
            record.EventId,
            AdminActivityFeatures.Of(record.EventId)?.Key,
            record.Level switch
            {
                AuditLogLevel.Information => AdminActivityOutcome.Succeeded,
                AuditLogLevel.Warning => AdminActivityOutcome.Refused,
                _ => AdminActivityOutcome.Failed,
            },
            fields.Operation,
            fields.Actor,
            fields.ActorSid,
            fields.Targets,
            fields.Message);

    public void Dispose() => _reads.Dispose();

    // Words are looked for in the whole message, not only the part that's shown.
    private static bool Matches(AuditRecordFields item, Filter filter, string? guid, string? sid)
    {
        if (filter.Actor is { } actor && item.Actor?.Contains(actor, StringComparison.OrdinalIgnoreCase) != true &&
            !string.Equals(item.ActorSid, actor, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (filter.Text is { } text && !item.Text.Contains(text, StringComparison.OrdinalIgnoreCase) &&
            item.Operation?.Contains(text, StringComparison.OrdinalIgnoreCase) != true)
        {
            return false;
        }

        // About the object, or done by it, as the request's scope names them. Message text never counts: it can hold what
        // someone typed, such as a username that looks like an objectGUID.
        return guid is null ||
               item.Targets.Contains(guid, StringComparer.OrdinalIgnoreCase) ||
               (sid is not null && (item.Targets.Contains(sid, StringComparer.OrdinalIgnoreCase) || string.Equals(item.ActorSid, sid, StringComparison.OrdinalIgnoreCase)));
    }

    // Trimmed text, or null when it's too long or spans lines; empty when there's none.
    private static string? Words(string? value)
    {
        var text = value?.Trim() ?? string.Empty;
        return text.Length > AdminActivityRequest.MaxTextLength || text.Any(char.IsControl) ? null : text;
    }

    private static DateTimeOffset Later(DateTimeOffset one, DateTimeOffset other) => one > other ? one : other;
}
