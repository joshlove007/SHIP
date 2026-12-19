namespace Ship.Broker.Core.Observability;

/// <summary>A connection to a syslog server that sends one formatted message at a time.</summary>
public interface ISyslogTransport : IDisposable
{
    /// <exception cref="SyslogSendException">It didn't go out; the message says why, safe to log.</exception>
    Task SendAsync(byte[] message, CancellationToken cancellationToken);
}
