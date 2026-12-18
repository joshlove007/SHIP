using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Ship.Portal.RemoteInstall;

/// <summary>Connects to WinRM over TCP, with TLS for HTTPS, and signs in with NTLM.</summary>
internal sealed class WinRmConnector : IWinRmConnector
{
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(90);

    /// <summary>The ports to connect to. Only tests change them; messages still name the standard ones.</summary>
    internal int HttpsPort { get; init; } = WinRmTarget.HttpsPort;

    internal int HttpPort { get; init; } = WinRmTarget.HttpPort;

    public async Task<HttpsProbe> ProbeHttpsAsync(string host, CancellationToken cancellationToken)
    {
        ServerCertificate? seen = null;
        var errors = SslPolicyErrors.None;
        try
        {
            await using var connection = await OpenAsync(host, HttpsPort, (certificate, policyErrors) =>
            {
                seen = Describe(certificate);
                errors = policyErrors;
                return true;
            }, cancellationToken);
        }
        catch (Exception exception) when (exception is IOException or SocketException or AuthenticationException or OperationCanceledException &&
                                          !cancellationToken.IsCancellationRequested)
        {
            return new HttpsProbe(false, null, false, exception is OperationCanceledException ? "no answer" : exception.Message);
        }

        if (seen is null)
        {
            return new HttpsProbe(false, null, false, "no certificate");
        }

        return new HttpsProbe(true, seen, errors == SslPolicyErrors.None, Explain(errors));
    }

    public IWinRmTransport Connect(WinRmTarget target, RemoteCredential credential)
    {
        if (target.UseHttps && target.CertificateSha256 is null)
        {
            throw new ArgumentException("HTTPS needs the certificate to pin.", nameof(target));
        }

        return new WinRmHttpTransport(
            target,
            async cancellationToken =>
            {
                bool? matched = null;
                try
                {
                    return await OpenAsync(target.Host, target.UseHttps ? HttpsPort : HttpPort, target.UseHttps
                        ? (certificate, _) => (matched = certificate is not null &&
                            CryptographicOperations.FixedTimeEquals(Convert.FromHexString(Sha256(certificate)), Convert.FromHexString(target.CertificateSha256!))).Value
                        : null, cancellationToken);
                }
                catch (AuthenticationException exception) when (matched == false)
                {
                    throw new WinRmException(WinRmFailure.CertificateChanged,
                        $"{target.Host} showed a different HTTPS certificate than the one you confirmed, so SHIP didn't sign in.", exception);
                }
            },
            binding => new NtlmWinRmAuthentication(credential.ToNetworkCredential(), target.ServicePrincipalName, binding, encrypt: !target.UseHttps),
            RequestTimeout);
    }

    private static async Task<WinRmStream> OpenAsync(string host, int port, Func<X509Certificate?, SslPolicyErrors, bool>? validate, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ConnectTimeout);
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(host, port, timeout.Token);
            Stream stream = client.GetStream();
            ChannelBinding? binding = null;
            if (validate is not null)
            {
                var tls = new SslStream(stream, leaveInnerStreamOpen: false);
                stream = tls;
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = host,
                    RemoteCertificateValidationCallback = (_, certificate, _, errors) => validate(certificate, errors),
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                }, timeout.Token);
                binding = tls.TransportContext?.GetChannelBinding(ChannelBindingKind.Endpoint);
            }

            return new WinRmStream(new OwnedStream(stream, client), binding);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static ServerCertificate? Describe(X509Certificate? certificate)
    {
        if (certificate is null)
        {
            return null;
        }

        // SslStream owns the certificate it hands out, so only a copy made here is disposed.
        var copy = certificate as X509Certificate2 is null ? X509CertificateLoader.LoadCertificate(certificate.GetRawCertData()) : null;
        var certificate2 = copy ?? (X509Certificate2)certificate;
        try
        {
            return new ServerCertificate(
                certificate2.Subject,
                certificate2.Issuer,
                certificate2.NotBefore.ToUniversalTime(),
                certificate2.NotAfter.ToUniversalTime(),
                certificate2.GetCertHashString(HashAlgorithmName.SHA1),
                Sha256(certificate2));
        }
        finally
        {
            copy?.Dispose();
        }
    }

    private static string Sha256(X509Certificate certificate) => Convert.ToHexStringLower(SHA256.HashData(certificate.GetRawCertData()));

    private static string? Explain(SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None)
        {
            return null;
        }

        var problems = new List<string>();
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors))
        {
            problems.Add("it isn't issued by a certificate authority this portal trusts, or it has expired");
        }

        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
        {
            problems.Add("it is for a different name");
        }

        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
        {
            problems.Add("there is none");
        }

        return string.Join(", and ", problems);
    }

    /// <summary>The network stream and the socket under it, closed together.</summary>
    private sealed class OwnedStream(Stream inner, TcpClient client) : Stream
    {
        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => inner.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
                client.Dispose();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await inner.DisposeAsync();
            client.Dispose();
            await base.DisposeAsync();
        }
    }
}
