namespace Ship.Broker.Core.Observability;

/// <summary>The lowest level forwarded, in the event log's terms.</summary>
public enum AuditSeverity
{
    Information = 2,
    Warning = 3,
    Error = 4,
    Critical = 5,
}
