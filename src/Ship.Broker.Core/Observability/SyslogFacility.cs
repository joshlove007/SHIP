namespace Ship.Broker.Core.Observability;

/// <summary>Syslog facilities (RFC 5424 section 6.2.1) that make sense for audit events.</summary>
public enum SyslogFacility
{
    Auth = 4,
    AuthPriv = 10,
    LogAudit = 13,
    Local0 = 16,
    Local1 = 17,
    Local2 = 18,
    Local3 = 19,
    Local4 = 20,
    Local5 = 21,
    Local6 = 22,
    Local7 = 23,
}
