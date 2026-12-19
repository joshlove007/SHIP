namespace Ship.Broker.Core.Observability;

/// <summary>Why a syslog message didn't go out, in words safe for the event log and Settings.</summary>
public sealed class SyslogSendException : Exception
{
    public SyslogSendException()
    {
    }

    public SyslogSendException(string message)
        : base(message)
    {
    }

    public SyslogSendException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
