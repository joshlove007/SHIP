namespace Ship.Broker.Core.History;

/// <summary>
/// Where SHIP's own events are kept, for the activity log. On a domain controller that's the broker's entries in the
/// Application log, read with the broker's own rights; the portal never reads the log itself. Hosts without one (direct LDAP
/// mode) keep <see cref="UnavailableAuditLog"/>, and the activity log is refused there.
/// </summary>
public interface IAuditLogReader
{
    /// <summary>False where there is no log to read; every activity request is then refused before this is asked.</summary>
    bool IsAvailable { get; }

    /// <summary>
    /// SHIP's events matching <paramref name="query"/>, newest first, at most <see cref="AuditLogQuery.MaxRecords"/>;
    /// <see cref="AuditLogRead.More"/> when more matched. Throws <see cref="AuditLogException"/> when the log can't be read.
    /// </summary>
    Task<AuditLogRead> ReadAsync(AuditLogQuery query, CancellationToken cancellationToken);
}

/// <summary>Levels an event can be written at, as the event log keeps them.</summary>
public enum AuditLogLevel
{
    Information,
    Warning,
    Error,
}

/// <summary>
/// What the broker asks the log for: only typed values, so nothing the portal sent becomes part of a query on its own.
/// Text filters (who, which object, words) are applied by the broker core afterwards.
/// </summary>
/// <param name="From">Events at or after this time.</param>
/// <param name="To">Events before this time.</param>
/// <param name="Ranges">Event IDs to include; never empty.</param>
/// <param name="Levels">Levels to include; null for all.</param>
/// <param name="MaxRecordId">The newest record number to include; null for all.</param>
public sealed record AuditLogQuery(
    DateTimeOffset From,
    DateTimeOffset To,
    IReadOnlyList<(int First, int Last)> Ranges,
    IReadOnlyList<AuditLogLevel>? Levels,
    int MaxRecords,
    long? MaxRecordId = null);

/// <summary>One event as the log keeps it: <see cref="Text"/> is the whole entry, scope lines and message (<see cref="AuditRecordText"/> reads it).</summary>
public sealed record AuditLogRecord(long RecordId, DateTimeOffset Time, int EventId, AuditLogLevel Level, string Text);

public sealed record AuditLogRead(IReadOnlyList<AuditLogRecord> Records, bool More);
