using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Ship.Ldap;

/// <summary>
/// Decides whether to trust the directory server's TLS certificate. It must name the server SHIP connected to, and chain
/// either to the container's trusted roots or, when a CA file is configured, to that CA and nothing else. There is no
/// setting that turns the check off.
/// </summary>
public sealed class LdapServerCertificate
{
    private static readonly Oid ServerAuthentication = new("1.3.6.1.5.5.7.3.1");

    private readonly string _host;
    private readonly X509Certificate2Collection? _roots;

    public LdapServerCertificate(string host, X509Certificate2Collection? customRoots)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        _host = host;
        _roots = customRoots is { Count: > 0 } ? customRoots : null;
    }

    /// <summary>The validator for <paramref name="settings"/>, reading its CA file now.</summary>
    /// <exception cref="InvalidOperationException">The CA file can't be read or holds no certificate.</exception>
    public static LdapServerCertificate For(LdapConnectionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return new LdapServerCertificate(settings.Server, LoadRoots(settings.CaCertificateFile));
    }

    /// <summary>The certificates in a PEM file, or null when <paramref name="path"/> is empty.</summary>
    /// <exception cref="InvalidOperationException">The file can't be read or holds no certificate.</exception>
    public static X509Certificate2Collection? LoadRoots(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        var roots = new X509Certificate2Collection();
        try
        {
            roots.ImportFromPemFile(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            throw new InvalidOperationException($"The CA certificate file {path} can't be read: {ex.GetType().Name}.", ex);
        }

        return roots.Count > 0 ? roots : throw new InvalidOperationException($"The CA certificate file {path} holds no PEM certificate.");
    }

    /// <summary>For <see cref="RemoteCertificateValidationCallback"/>: true only for a certificate SHIP may trust.</summary>
    public bool Validate(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) => Check(certificate, chain, errors) is null;

    /// <summary>Why the certificate isn't trusted (for the log), or null when it is.</summary>
    public string? Check(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if (certificate is null || errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
        {
            return "the server sent no certificate";
        }

        using var server = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        if (!server.MatchesHostname(_host))
        {
            return $"the certificate ({server.Subject}) isn't issued for {_host}";
        }

        if (_roots is null)
        {
            // The platform already built the chain against the trusted roots; the name was checked above.
            return (errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) == SslPolicyErrors.None
                ? null
                : $"the certificate ({server.Subject}, issued by {server.Issuer}) doesn't chain to a trusted root: {errors}";
        }

        using var custom = new X509Chain();
        custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        custom.ChainPolicy.CustomTrustStore.AddRange(_roots);
        // A private CA's revocation lists are usually out of the container's reach; the chain to the configured CA is what counts.
        custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        custom.ChainPolicy.ApplicationPolicy.Add(ServerAuthentication);
        if (chain is not null)
        {
            foreach (var element in chain.ChainElements.Skip(1))
            {
                custom.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }

        return custom.Build(server)
            ? null
            : $"the certificate ({server.Subject}, issued by {server.Issuer}) doesn't chain to the configured CA: " +
              string.Join(", ", custom.ChainStatus.Select(status => status.Status));
    }
}
