using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Broker.Core.History;
using Ship.Broker.Core.Operations;

namespace Ship.Ldap.History;

/// <summary>
/// Writes SHIP's events to <see cref="FileAuditLog"/>: those from SHIP's own code (categories starting with <c>Ship</c>) with
/// an event ID, at Information or above, in the same shape as the Windows broker's Application log entries (which
/// <see cref="AuditRecordText"/> reads). Never the exception.
/// </summary>
public sealed class FileAuditLogLoggerProvider(FileAuditLog log, TimeProvider time) : ILoggerProvider, ISupportExternalScope
{
    private IExternalScopeProvider _scopes = new LoggerExternalScopeProvider();

    public ILogger CreateLogger(string categoryName) =>
        categoryName.StartsWith("Ship", StringComparison.Ordinal) ? new Logger(this, categoryName) : NullLogger.Instance;

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider ?? new LoggerExternalScopeProvider();

    public void Dispose()
    {
        // Nothing to release: the log opens its file for each event.
    }

    private sealed class Logger(FileAuditLogLoggerProvider provider, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => provider._scopes.Push(state);

        public bool IsEnabled(LogLevel logLevel) => logLevel is >= LogLevel.Information and < LogLevel.None;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (eventId.Id <= 0 || !IsEnabled(logLevel))
            {
                return;
            }

            var scopes = new AuditScope?[1];
            provider._scopes.ForEachScope(static (scope, found) => found[0] = scope as AuditScope ?? found[0], scopes);
            var text = new StringBuilder().Append("Category: ").Append(category).Append("\nEventId: ").Append(eventId.Id);
            foreach (var (key, value) in scopes[0] ?? Enumerable.Empty<KeyValuePair<string, object>>())
            {
                text.Append('\n').Append(key).Append(": ").Append(value);
            }

            text.Append("\n\n").Append(formatter(state, null));
            var level = logLevel switch
            {
                LogLevel.Information => AuditLogLevel.Information,
                LogLevel.Warning => AuditLogLevel.Warning,
                _ => AuditLogLevel.Error,
            };
            provider.Append(eventId.Id, level, text.ToString());
        }
    }

    private void Append(int eventId, AuditLogLevel level, string text) => log.Append(time.GetUtcNow(), eventId, level, text);
}
