namespace Ship.Channel;

/// <summary>What the portal's metrics (<c>/metrics</c>) ask the broker for: counts only the broker sees.</summary>
public static class ObservabilityOperations
{
    /// <summary>No payload → <see cref="BrokerCounters"/>. Totals since the broker started, nothing about any account.</summary>
    public const string Counters = "observability.counters";
}

/// <summary>
/// Totals since the broker started: emails and push messages it sent (or failed to send), and audit events it forwarded to
/// syslog or dropped because the syslog server couldn't keep up.
/// </summary>
public sealed record BrokerCounters(long MailSent, long MailFailed, long PushSent, long PushFailed, long AuditForwarded, long AuditDropped);
