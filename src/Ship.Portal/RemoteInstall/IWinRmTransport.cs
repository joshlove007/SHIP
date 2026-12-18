namespace Ship.Portal.RemoteInstall;

/// <summary>Sends WS-Management messages to one domain controller. <see cref="WinRmHttpTransport"/> is the real one.</summary>
internal interface IWinRmTransport : IAsyncDisposable
{
    /// <summary>Sends one SOAP envelope and returns the HTTP status and the (decrypted) SOAP reply.</summary>
    /// <exception cref="WinRmException">The DC couldn't be reached, refused the sign-in, or answered with something that isn't WinRM.</exception>
    Task<WinRmReply> SendAsync(string envelope, CancellationToken cancellationToken);
}

internal sealed record WinRmReply(int StatusCode, string Body);
