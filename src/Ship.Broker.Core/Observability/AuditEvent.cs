namespace Ship.Broker.Core.Observability;

/// <summary>
/// One audit event on its way to syslog: what the event log shows (ID, level, message) and the request's audit lines
/// (<see cref="Operations.AuditScope"/>). Only identifiers and outcomes, never secrets: the message is the event's own text,
/// which never holds passwords, codes or tokens.
/// </summary>
public sealed record AuditEvent(
    DateTimeOffset Timestamp,
    int EventId,
    AuditSeverity Severity,
    string Message,
    string? Operation = null,
    string? Actor = null,
    string? ActorSid = null,
    IReadOnlyList<string>? Targets = null,
    string? ClientAddress = null,
    string? Outcome = null)
{
    /// <summary>The outcome syslog reports: success for information, failure for warnings (refusals), error for errors.</summary>
    public string EffectiveOutcome => Outcome ?? Severity switch
    {
        AuditSeverity.Information => "success",
        AuditSeverity.Warning => "failure",
        _ => "error",
    };
}
