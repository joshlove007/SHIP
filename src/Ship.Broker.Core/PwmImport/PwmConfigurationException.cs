namespace Ship.Broker.Core.PwmImport;

/// <summary>A file that isn't a PWM configuration SHIP can read. The message is for the admin and never quotes the file.</summary>
public sealed class PwmConfigurationException : Exception
{
    public PwmConfigurationException()
    {
    }

    public PwmConfigurationException(string message)
        : base(message)
    {
    }

    public PwmConfigurationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
