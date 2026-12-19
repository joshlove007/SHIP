namespace Ship.Broker.Core.Observability;

/// <summary>Where syslog messages go and how the server is checked.</summary>
public sealed record SyslogTarget(string Host, int Port, SyslogProtocol Protocol, string? CaCertificate, string? CertificatePin)
{
    // The CA is long and not a secret, but it's noise in a log line.
    public override string ToString() => $"{Host}:{Port} over {Protocol}";
}
