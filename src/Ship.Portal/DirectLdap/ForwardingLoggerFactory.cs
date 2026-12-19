namespace Ship.Portal.DirectLdap;

/// <summary>
/// The portal's loggers for the broker logic in direct LDAP mode, with audit forwarding added (the broker service adds it to
/// its own logging the same way): every logger writes to the portal's log and hands SHIP's audit events to the forwarder.
/// </summary>
internal sealed class ForwardingLoggerFactory(ILoggerFactory inner, ILoggerProvider forwarding) : ILoggerFactory
{
    public ILogger CreateLogger(string categoryName) => new Both(inner.CreateLogger(categoryName), forwarding.CreateLogger(categoryName));

    // The portal's own factory isn't this one's to change.
    public void AddProvider(ILoggerProvider provider) => throw new NotSupportedException();

    public void Dispose() => forwarding.Dispose();

    private sealed class Both(ILogger first, ILogger second) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => new Scopes(first.BeginScope(state), second.BeginScope(state));

        public bool IsEnabled(LogLevel logLevel) => first.IsEnabled(logLevel) || second.IsEnabled(logLevel);

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (first.IsEnabled(logLevel))
            {
                first.Log(logLevel, eventId, state, exception, formatter);
            }

            if (second.IsEnabled(logLevel))
            {
                second.Log(logLevel, eventId, state, exception, formatter);
            }
        }
    }

    private sealed class Scopes(IDisposable? first, IDisposable? second) : IDisposable
    {
        public void Dispose()
        {
            second?.Dispose();
            first?.Dispose();
        }
    }
}