using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Alerts;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Observability;

/// <summary>
/// Hands SHIP's audit events to <see cref="AuditForwarder"/>: events from SHIP's own code (categories starting with
/// <c>Ship</c>) that have an event ID, at Information or above, with the request's <see cref="AuditScope"/> (operation, actor,
/// targets, client address). Only the event's formatted message travels, as the event log shows it; nothing else the event
/// was logged with, and never the exception.
/// </summary>
/// <param name="forwarder">
/// Found on first use rather than injected, because the forwarder logs through the logger factory this provider is part of.
/// </param>
public sealed class AuditForwardingLoggerProvider(Func<AuditForwarder?> forwarder, Func<RecoveryRefusals?>? refusals = null) : ILoggerProvider, ISupportExternalScope
{
    [ThreadStatic]
    private static bool t_resolving;

    private readonly Lock _gate = new();
    private IExternalScopeProvider _scopes = new LoggerExternalScopeProvider();
    private AuditForwarder? _forwarder;
    private TimeProvider _time = TimeProvider.System;

    /// <summary>For tests: the clock events are stamped with.</summary>
    public TimeProvider Time
    {
        get => _time;
        init => _time = value ?? TimeProvider.System;
    }

    public ILogger CreateLogger(string categoryName) =>
        categoryName.StartsWith("Ship", StringComparison.Ordinal) ? new Logger(this) : Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider ?? new LoggerExternalScopeProvider();

    public void Dispose()
    {
        // Nothing to release: the forwarder belongs to the broker's services.
    }

    private AuditForwarder? Forwarder()
    {
        if (_forwarder is { } known)
        {
            return known;
        }

        // An event logged while the forwarder itself is being created (its settings, say) isn't forwarded.
        if (t_resolving)
        {
            return null;
        }

        t_resolving = true;
        try
        {
            var found = forwarder();
            lock (_gate)
            {
                _forwarder ??= found;
            }

            return found;
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
        {
            return null;
        }
        finally
        {
            t_resolving = false;
        }
    }

    // Looked up on each use: the counter has no dependencies, so this can't recurse into logging.
    private RecoveryRefusals? Refusals()
    {
        try
        {
            return refusals?.Invoke();
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
    }

    internal static AuditSeverity? SeverityOf(LogLevel level) => level switch
    {
        LogLevel.Information => AuditSeverity.Information,
        LogLevel.Warning => AuditSeverity.Warning,
        LogLevel.Error => AuditSeverity.Error,
        LogLevel.Critical => AuditSeverity.Critical,
        _ => null,
    };

    private sealed class Logger(AuditForwardingLoggerProvider provider) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => provider._scopes.Push(state);

        public bool IsEnabled(LogLevel logLevel) => SeverityOf(logLevel) is not null;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            // Admin alerts count these, whether or not anything is forwarded.
            if (RecoveryRefusals.Counts(eventId.Id))
            {
                provider.Refusals()?.Record();
            }

            if (eventId.Id <= 0 || SeverityOf(logLevel) is not { } severity || provider.Forwarder() is not { } forwarder || !forwarder.Wants(eventId.Id, severity))
            {
                return;
            }

            try
            {
                var scopes = new AuditScope?[1];
                provider._scopes.ForEachScope(static (scope, found) => found[0] = scope as AuditScope ?? found[0], scopes);
                var audit = scopes[0];
                var lines = audit?.ToDictionary(pair => pair.Key, pair => pair.Value?.ToString(), StringComparer.Ordinal) ?? [];
                forwarder.Enqueue(new AuditEvent(
                    provider.Time.GetUtcNow(),
                    eventId.Id,
                    severity,
                    formatter(state, null),
                    lines.GetValueOrDefault(AuditScope.OperationKey),
                    lines.GetValueOrDefault(AuditScope.ActorKey),
                    lines.GetValueOrDefault(AuditScope.ActorSidKey),
                    lines.GetValueOrDefault(AuditScope.TargetsKey) is { Length: > 0 } targets ? targets.Split(", ", StringSplitOptions.RemoveEmptyEntries) : null,
                    audit?.ClientAddress));
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Forwarding must never break the code that logged; the event log still has the event.
            }
        }
    }
}
