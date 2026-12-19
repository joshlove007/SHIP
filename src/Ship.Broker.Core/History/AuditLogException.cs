namespace Ship.Broker.Core.History;

/// <summary>The log couldn't be read (it's missing, or Windows refused). The message is for the broker's own event log.</summary>
public sealed class AuditLogException : Exception
{
    public AuditLogException()
    {
    }

    public AuditLogException(string message)
        : base(message)
    {
    }

    public AuditLogException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
