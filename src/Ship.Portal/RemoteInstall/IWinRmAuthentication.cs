namespace Ship.Portal.RemoteInstall;

/// <summary>One sign-in to WinRM and, after it, the keys that seal messages on that connection.</summary>
internal interface IWinRmAuthentication : IDisposable
{
    /// <summary>The next token for the <c>Authorization: Negotiate</c> header, or null when there is nothing more to send.</summary>
    /// <param name="failed">True when the server's token was refused or the sign-in can't go on.</param>
    byte[]? NextToken(ReadOnlySpan<byte> incoming, out bool failed);

    bool IsAuthenticated { get; }

    /// <summary>Signs and encrypts a message: the 16-byte NTLM signature followed by the encrypted bytes.</summary>
    byte[] Wrap(ReadOnlySpan<byte> message);

    /// <summary>Checks and decrypts what <see cref="Wrap"/> produced on the other side.</summary>
    /// <exception cref="WinRmException">The signature didn't verify or the message wasn't encrypted.</exception>
    byte[] Unwrap(ReadOnlySpan<byte> sealedMessage);
}
