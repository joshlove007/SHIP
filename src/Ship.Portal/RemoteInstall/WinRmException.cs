namespace Ship.Portal.RemoteInstall;

internal enum WinRmFailure
{
    /// <summary>No connection: wrong name, port closed, firewall, TLS failed.</summary>
    Unreachable,

    /// <summary>The DC refused the username and password, or the account may not use WinRM.</summary>
    SignInRefused,

    /// <summary>The HTTPS certificate isn't the one that was confirmed.</summary>
    CertificateChanged,

    /// <summary>The connection dropped while waiting for an answer.</summary>
    ConnectionLost,

    /// <summary>WinRM answered with a SOAP fault.</summary>
    Fault,

    /// <summary>The answer wasn't WinRM as SHIP knows it (for example, unencrypted where encryption was required).</summary>
    Protocol,
}

/// <summary>A WinRM failure, with a message that can be shown to the admin. Never contains the password.</summary>
internal sealed class WinRmException(WinRmFailure failure, string message, Exception? inner = null) : Exception(message, inner)
{
    public WinRmFailure Failure { get; } = failure;

    /// <summary>For <see cref="WinRmFailure.Fault"/>: the WS-Management fault subcode, for example <c>w:TimedOut</c>.</summary>
    public string? FaultCode { get; init; }

    /// <summary>For <see cref="WinRmFailure.Fault"/>: the code in the WSManFault detail, for example <c>5</c> or <c>2150858793</c>.</summary>
    public string? WsManCode { get; init; }

    /// <summary>The fault WinRM answers a Receive with when the command printed nothing in time. Not an error.</summary>
    public bool IsOperationTimeout { get; init; }
}
