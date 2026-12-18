namespace Ship.Ldap.Client;

/// <summary>
/// The server answered with something other than success, or couldn't be reached. <see cref="DiagnosticMessage"/> is the
/// server's text (for Active Directory it holds the Windows error, such as 0000052D for a password that breaks the rules);
/// it never contains the password.
/// </summary>
internal sealed class LdapResultException : Exception
{
    public LdapResultException(int resultCode, string? diagnosticMessage, Exception? innerException = null)
        : base($"LDAP result {resultCode}: {diagnosticMessage}", innerException)
    {
        ResultCode = resultCode;
        DiagnosticMessage = diagnosticMessage ?? string.Empty;
    }

    public LdapResultException()
        : this(LdapResultCodes.OperationsError, null)
    {
    }

    public LdapResultException(string message)
        : this(LdapResultCodes.OperationsError, message)
    {
    }

    public LdapResultException(string message, Exception innerException)
        : this(LdapResultCodes.OperationsError, message, innerException)
    {
    }

    public int ResultCode { get; }

    public string DiagnosticMessage { get; }

    /// <summary>For a refused bind as a user: what the password policy control said, when the server sent one.</summary>
    public PasswordPolicyResponse? BindPolicy { get; init; }

    /// <summary>Whether the server's message carries <paramref name="code"/>, such as Active Directory's 0000052D.</summary>
    public bool Mentions(string code) => DiagnosticMessage.Contains(code, StringComparison.OrdinalIgnoreCase);
}
