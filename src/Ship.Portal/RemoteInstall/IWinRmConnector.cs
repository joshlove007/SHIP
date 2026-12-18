namespace Ship.Portal.RemoteInstall;

/// <summary>Opens connections to WinRM on a DC. The seam tests replace.</summary>
internal interface IWinRmConnector
{
    /// <summary>Looks at the HTTPS listener (port 5986) without signing in: is it there, and is its certificate trusted?</summary>
    Task<HttpsProbe> ProbeHttpsAsync(string host, CancellationToken cancellationToken);

    /// <summary>A transport that signs in with <paramref name="credential"/> when it first sends.</summary>
    IWinRmTransport Connect(WinRmTarget target, RemoteCredential credential);
}

/// <summary>What the HTTPS listener showed before anything was sent to it.</summary>
/// <param name="Reachable">False when nothing answered TLS on port 5986.</param>
/// <param name="Certificate">The listener's certificate when it was reachable.</param>
/// <param name="Trusted">The certificate chains to a root this portal trusts and names the host.</param>
/// <param name="Problem">Why it wasn't reachable, or why the certificate isn't trusted.</param>
internal sealed record HttpsProbe(bool Reachable, ServerCertificate? Certificate, bool Trusted, string? Problem);

/// <param name="Thumbprint">SHA-1, uppercase hex: what Windows shows in the certificate store and the WinRM listener.</param>
/// <param name="Sha256">SHA-256, lowercase hex: what SHIP pins for the install.</param>
internal sealed record ServerCertificate(string Subject, string Issuer, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string Thumbprint, string Sha256);
