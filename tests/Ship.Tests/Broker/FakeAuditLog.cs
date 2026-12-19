using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.History;

namespace Ship.Tests.Broker;

/// <summary>
/// The broker's Application log, in memory: a logger provider that writes each event the way .NET's event log logger does
/// (Category and EventId lines, a line per scope value, a blank line, the message), and the <see cref="IAuditLogReader"/>
/// that reads them back. Like the service, it keeps only SHIP's events at Information and above.
/// </summary>
internal sealed class FakeAuditLog(TimeProvider time) : IAuditLogReader, ILoggerProvider, ISupportExternalScope
{
    private readonly Lock _lock = new();
    private readonly List<AuditLogRecord> _records = [];
    private IExternalScopeProvider? _scopes;
    private long _next = 1;

    public bool IsAvailable { get; set; } = true;

    /// <summary>Makes every read fail, as when Windows refuses.</summary>
    public bool Broken { get; set; }

    public List<AuditLogQuery> Queries { get; } = [];

    public IReadOnlyList<AuditLogRecord> Records
    {
        get
        {
            lock (_lock)
            {
                return [.. _records];
            }
        }
    }

    /// <summary>Serves this log to the broker: as its event log, and as where its events are written.</summary>
    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<IAuditLogReader>(this);
        services.AddSingleton<ILoggerFactory>(new LoggerFactory([this]));
        services.AddSingleton(typeof(ILogger<>), typeof(Logger<>));
    }

    /// <summary>An event as it is in the log, for events this broker didn't write (older versions, hand-made ones).</summary>
    public AuditLogRecord Add(int eventId, AuditLogLevel level, string text, DateTimeOffset? when = null)
    {
        lock (_lock)
        {
            var record = new AuditLogRecord(_next++, when ?? time.GetUtcNow(), eventId, level, text);
            _records.Add(record);
            return record;
        }
    }

    public Task<AuditLogRead> ReadAsync(AuditLogQuery query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        lock (_lock)
        {
            Queries.Add(query);
        }

        if (Broken)
        {
            throw new AuditLogException("The Application log can't be read.");
        }

        var matching = Records
            .Where(record => record.Time >= query.From && record.Time < query.To &&
                query.Ranges.Any(range => record.EventId >= range.First && record.EventId <= range.Last) &&
                (query.Levels is null || query.Levels.Contains(record.Level)) && (query.MaxRecordId is not { } newest || record.RecordId <= newest))
            .OrderByDescending(record => record.Time).ThenByDescending(record => record.RecordId)
            .ToList();
        return Task.FromResult(new AuditLogRead([.. matching.Take(query.MaxRecords)], matching.Count > query.MaxRecords));
    }

    public ILogger CreateLogger(string categoryName) => new Writer(this, categoryName);

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider;

    public void Dispose()
    {
    }

    private sealed class Writer(FakeAuditLog log, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => log._scopes?.Push(state);

        public bool IsEnabled(LogLevel logLevel) => logLevel is >= LogLevel.Information and < LogLevel.None && category.StartsWith("Ship", StringComparison.Ordinal);

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            // As Microsoft.Extensions.Logging.EventLog writes it.
            var text = new StringBuilder().Append("Category: ").AppendLine(category).Append("EventId: ").Append(eventId.Id).AppendLine();
            log._scopes?.ForEachScope((scope, builder) =>
            {
                if (scope is IEnumerable<KeyValuePair<string, object>> properties)
                {
                    foreach (var pair in properties)
                    {
                        builder.Append(pair.Key).Append(": ").AppendLine(pair.Value?.ToString());
                    }
                }
                else if (scope is not null)
                {
                    builder.AppendLine(scope.ToString());
                }
            }, text);
            text.AppendLine().AppendLine(formatter(state, exception));
            if (exception is not null)
            {
                text.AppendLine().AppendLine("Exception: ").Append(exception).AppendLine();
            }

            log.Add(eventId.Id, logLevel switch
            {
                LogLevel.Warning => AuditLogLevel.Warning,
                LogLevel.Error or LogLevel.Critical => AuditLogLevel.Error,
                _ => AuditLogLevel.Information,
            }, text.ToString());
        }
    }
}
