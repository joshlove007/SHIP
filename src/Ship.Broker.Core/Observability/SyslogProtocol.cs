namespace Ship.Broker.Core.Observability;

/// <summary>How syslog messages travel.</summary>
public enum SyslogProtocol
{
    /// <summary>RFC 5425: TCP with TLS 1.2 or later, the server's certificate checked.</summary>
    Tls,

    /// <summary>RFC 6587: plain TCP, octet-counted.</summary>
    Tcp,

    /// <summary>RFC 5426: one datagram per message. Lost messages go unnoticed.</summary>
    Udp,
}
