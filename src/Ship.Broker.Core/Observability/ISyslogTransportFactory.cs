namespace Ship.Broker.Core.Observability;

/// <summary>Opens connections to syslog servers (tests answer instead of the network).</summary>
public interface ISyslogTransportFactory
{
    /// <exception cref="SyslogSendException">It couldn't connect; the message says why, safe to log.</exception>
    Task<ISyslogTransport> ConnectAsync(SyslogTarget target, CancellationToken cancellationToken);
}
