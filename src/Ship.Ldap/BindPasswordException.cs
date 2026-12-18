namespace Ship.Ldap;

/// <summary>The service account's password file can't be used. The message names the file and why, never its content.</summary>
public sealed class BindPasswordException : Exception
{
    public BindPasswordException()
    {
    }

    public BindPasswordException(string message)
        : base(message)
    {
    }

    public BindPasswordException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
